use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;

use crate::db::models::SnippetRecord;
use crate::error::{AppError, AppResult};
use crate::security::auth::UnlockedAuth;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct UpsertSnippetRequest {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

pub async fn list_snippets(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<Vec<SnippetRecord>>> {
    Ok(Json(state.db.list_snippets().await?))
}

pub async fn create_snippet(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Json(req): Json<UpsertSnippetRequest>,
) -> AppResult<(StatusCode, Json<SnippetRecord>)> {
    if req.name.trim().is_empty() {
        return Err(AppError::BadRequest("Snippet name is required".to_string()));
    }
    if req.command.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Snippet command is required".to_string(),
        ));
    }

    let now = Utc::now().to_rfc3339();
    let snippet = SnippetRecord {
        id: Uuid::new_v4().to_string(),
        name: req.name.trim().to_string(),
        command: req.command,
        description: req.description,
        tags: req
            .tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        created_at: now.clone(),
        updated_at: now,
    };

    state.db.insert_snippet(snippet.clone()).await?;
    Ok((StatusCode::CREATED, Json(snippet)))
}

pub async fn update_snippet(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<UpsertSnippetRequest>,
) -> AppResult<Json<SnippetRecord>> {
    let existing = state
        .db
        .get_snippet(id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Snippet '{id}' not found")))?;

    if req.name.trim().is_empty() || req.command.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Snippet name and command are required".to_string(),
        ));
    }

    let snippet = SnippetRecord {
        id,
        name: req.name.trim().to_string(),
        command: req.command,
        description: req.description,
        tags: req
            .tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        created_at: existing.created_at,
        updated_at: Utc::now().to_rfc3339(),
    };

    state.db.update_snippet(snippet.clone()).await?;
    Ok(Json(snippet))
}

pub async fn delete_snippet(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    let deleted = state.db.delete_snippet(id.clone()).await?;
    if !deleted {
        return Err(AppError::NotFound(format!("Snippet '{id}' not found")));
    }
    Ok(StatusCode::NO_CONTENT)
}
