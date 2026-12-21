# OpsLink AI Copilot 2.0 — Model Capability Matrix & Precedence (`v2.0.0`)

## Tri-State Capability Semantics

Every capability on every registered model in `ai_model_capabilities` (`src/ai/gateway/mod.rs`, `src/ai/gateway/registry.rs`) uses a strict tri-state enum:
- `supported`: Explicitly verified or configured as supported.
- `unsupported`: Explicitly known to be unsupported — invoking it returns structured error `CAPABILITY_NOT_SUPPORTED` (never faked or silently ignored).
- `unknown`: Provider metadata did not state support — UI treats as unverified and never fabricates support.

## 4-Tier Precedence Hierarchy (Highest to Lowest)

1. **Administrator Manual Override** (`source = "manual_override"`, precedence `4`) — set via `PUT /api/v1/ai/models/{id}/capabilities`
2. **Official Verifiable Provider Metadata** (`source = "provider_metadata"`, precedence `3`) — populated via `POST /api/v1/ai/providers/{id}/sync-models`
3. **Authorized Capability Probe Result** (`source = "verified_probe"`, precedence `2`)
4. **Built-in Curated Model Capability Catalog** (`source = "builtin_catalog"`, precedence `1`, `src/ai/gateway/catalog.rs`) — conservative defaults; uncatalogued models default to `unknown` for optional capabilities

## Standardized Capabilities (24 Keys in `ALL_CAPABILITIES`)

| Category | Capability Keys |
|---|---|
| Core | `text`, `streaming`, `function_calling`, `parallel_tool_calls`, `structured_output`, `json_mode` |
| Multimodal Input | `vision`, `image_input`, `file_input`, `pdf_input`, `audio_input`, `video_input` |
| Multimodal Output | `image_generation`, `image_edit`, `audio_output`, `video_generation` |
| Reasoning & Tools | `reasoning`, `web_search`, `grounding`, `code_execution`, `context_caching`, `mcp` |
| Retrieval | `embeddings`, `rerank` |

## Tracked Model Attributes & Versioned Pricing

- **`ai_models`**: `id`, `provider_id`, `model_id`, `display_name`, `description`, `context_window`, `max_output_tokens`, `max_image_count`, `max_upload_size`, `supported_mime_types_json`, `supported_image_sizes_json`, `supported_parameters_json`, `enabled`, `priority`, `is_default`, `starred`, `last_verified_at`.
- **`ai_model_prices`**: append-only versioned snapshots (`version = 1, 2, ...`) with `input_price`, `output_price`, `cached_input_price`, `image_price`, `audio_price`, `video_price`, `currency` (`USD` / `CNY`), `effective_from`. Updating prices never corrupts historical billing records.

## Dynamic UI Gating (Implemented in `v2.0.0`)

- `ModelSwitcher.tsx` displays capability badges (`Vision`, `Tools`, `Think`, `Image`, `Search`), real `context_window`, USD/CNY pricing, and star/search filters.
- `AiWorkspace.tsx` dynamically enables/disables Deep Thinking, Web Search, Prompt Caching, and Asset Upload controls based on the selected model's capabilities, and routes `generate_image` tool calls through `ModelRouter` (failing honestly with `CAPABILITY_NOT_SUPPORTED` unless the model supports `image_generation` OR admin explicitly enabled `allow_cross_provider` on the `image_gen` scenario).
