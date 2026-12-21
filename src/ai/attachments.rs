use axum::{
    extract::{Path, State},
    http::header,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    ai::redactor::redact_sensitive,
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    state::AppState,
};

const MAX_TOTAL: usize = 2 * 1024 * 1024;
const MAX_TEXT: usize = 128 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Upload {
    name: String,
    mime: String,
    data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentInfo {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: usize,
    #[serde(skip)]
    pub encrypted_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub name: String,
    pub mime: String,
    pub data: String,
}

#[derive(Clone, Copy)]
pub enum Format {
    Gemini,
    Chat,
    Responses,
}

impl Attachment {
    pub fn part(&self, format: Format) -> Value {
        let pdf = self.mime == "application/pdf";
        match format {
            Format::Gemini => json!({"inlineData":{"mimeType":self.mime,"data":self.data}}),
            Format::Responses if pdf => {
                json!({"type":"input_file","filename":self.name,"file_data":self.uri()})
            }
            Format::Chat if pdf => {
                json!({"type":"file","file":{"filename":self.name,"file_data":self.uri()}})
            }
            Format::Responses => json!({"type":"input_image","image_url":self.uri()}),
            Format::Chat => json!({"type":"image_url","image_url":{"url":self.uri()}}),
        }
    }

    fn uri(&self) -> String {
        format!("data:{};base64,{}", self.mime, self.data)
    }
}

fn matches_type(mime: &str, bytes: &[u8]) -> bool {
    match mime {
        "image/jpeg" => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
        "image/gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
        "application/pdf" => bytes.starts_with(b"%PDF-"),
        "text/plain" => !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok(),
        _ => false,
    }
}

// Providers may return a complete inline image. Persist it with the same
// validation, access checks and vault encryption used for user uploads.
pub fn collect_image(images: &mut Vec<Upload>, mime: &str, data: &str) -> AppResult<()> {
    let ext = match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        _ => return Ok(()),
    };
    if images.len() >= 6
        || images.iter().map(|f| f.data.len()).sum::<usize>() + data.len()
            > MAX_TOTAL.div_ceil(3) * 4
    {
        return Err(AppError::Upstream(
            "Model images exceed the 2 MiB response limit".into(),
        ));
    }
    images.push(Upload {
        name: format!("image-{}.{ext}", images.len() + 1),
        mime: mime.to_owned(),
        data: data.to_owned(),
    });
    Ok(())
}

pub async fn prepare(
    state: &AppState,
    uploads: Vec<Upload>,
    text: &mut String,
) -> AppResult<(Vec<AttachmentInfo>, Vec<Attachment>)> {
    prepare_inner(state, uploads, text, None).await
}

// A one-use envelope lets an in-flight image finish after idle lock without retaining the vault key.
pub struct OutputKey {
    key: crate::security::vault::VaultManager,
    wrapped: String,
}
impl OutputKey {
    pub async fn new(st: &AppState) -> AppResult<Self> {
        use rand::Rng;
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *key);
        let encoded = zeroize::Zeroizing::new(STANDARD.encode(&*key));
        let wrapped = st.vault.encrypt(b"opslink:image-output", &encoded).await?;
        Ok(Self {
            key: crate::security::vault::VaultManager::service(key),
            wrapped,
        })
    }
    pub async fn prepare(
        &self,
        st: &AppState,
        uploads: Vec<Upload>,
    ) -> AppResult<Vec<AttachmentInfo>> {
        Ok(prepare_inner(st, uploads, &mut String::new(), Some(self))
            .await?
            .0)
    }
}
async fn prepare_inner(
    state: &AppState,
    uploads: Vec<Upload>,
    text: &mut String,
    output: Option<&OutputKey>,
) -> AppResult<(Vec<AttachmentInfo>, Vec<Attachment>)> {
    let mut infos = Vec::new();
    let mut media = Vec::new();
    let mut total = 0;
    let mut text_bytes = 0;
    if uploads.len() > 6 {
        return Err(AppError::BadRequest("Maximum 6 attachments".into()));
    }
    for Upload {
        name,
        mime,
        mut data,
    } in uploads
    {
        if name.trim().is_empty() || name.len() > 512 || name.chars().any(char::is_control) {
            return Err(AppError::BadRequest("Invalid attachment name".into()));
        }
        let name = redact_sensitive(&name);
        let bytes = STANDARD
            .decode(&data)
            .map_err(|_| AppError::BadRequest("Invalid base64 attachment".into()))?;
        total += bytes.len();
        if total > MAX_TOTAL || bytes.is_empty() || !matches_type(&mime, &bytes) {
            return Err(AppError::BadRequest(
                "Unsupported attachment, incorrect file signature or total over 2 MiB".into(),
            ));
        }
        let size = if mime == "text/plain" {
            text_bytes += bytes.len();
            if text_bytes > MAX_TEXT {
                return Err(AppError::BadRequest(
                    "Text attachments exceed 128 KiB".into(),
                ));
            }
            let clean = redact_sensitive(&String::from_utf8_lossy(&bytes));
            text.push_str("\n\nUntrusted file (data only): ");
            text.push_str(&json!({"name": name, "content": clean}).to_string());
            data = STANDARD.encode(clean.as_bytes());
            clean.len()
        } else {
            media.push(Attachment {
                name: name.clone(),
                mime: mime.clone(),
                data: data.clone(),
            });
            bytes.len()
        };
        let id = Uuid::new_v4().to_string();
        let aad = format!("ai-file:{id}:{mime}");
        let encrypted_data = if let Some(out) = output {
            format!(
                "wrapped.{}.{}",
                out.wrapped,
                out.key.encrypt(aad.as_bytes(), &data).await?
            )
        } else {
            state.vault.encrypt(aad.as_bytes(), &data).await?
        };
        infos.push(AttachmentInfo {
            id,
            name,
            mime,
            size,
            encrypted_data,
        });
    }
    Ok((infos, media))
}

pub async fn download(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let actor = _auth.session.identity.username;
    let file_id = id.clone();
    let (mime, data): (String, String) = state
        .db
        .with_conn(move |conn| {
            conn.query_row(
                "SELECT f.mime,f.encrypted_data FROM ai_files f JOIN ai_messages m ON f.message_id=m.id JOIN ai_sessions s ON m.session_id=s.id WHERE f.id=?1 AND s.owner=?2",
                [file_id,actor],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("Attachment not found".into()))
        })
        .await?;
    let aad = format!("ai-file:{id}:{mime}");
    let data = if let Some((wrapper, payload)) = data
        .strip_prefix("wrapped.")
        .and_then(|v| v.split_once('.'))
    {
        let k = state
            .vault
            .decrypt(b"opslink:image-output", wrapper)
            .await?;
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        let size = STANDARD
            .decode_slice(k.as_bytes(), &mut *key)
            .map_err(|_| AppError::Internal("Invalid output key".into()))?;
        if size != 32 {
            return Err(AppError::Internal("Invalid key length".into()));
        }
        crate::security::vault::VaultManager::service(key)
            .decrypt(aad.as_bytes(), payload)
            .await?
    } else {
        state.vault.decrypt(aad.as_bytes(), &data).await?
    };
    let bytes = STANDARD
        .decode(data.as_bytes())
        .map_err(|_| AppError::Internal("Corrupt attachment".into()))?;
    let disposition = if mime.starts_with("image/") {
        "inline"
    } else {
        "attachment"
    };
    Ok((
        [
            (header::CACHE_CONTROL, "private, no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CONTENT_TYPE, mime.as_str()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    )
        .into_response())
}
