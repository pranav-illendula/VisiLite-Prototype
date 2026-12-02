from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    llm_provider: str = "gemini"
    llm_model: str = "gemini-2.0-flash"
    llm_api_key: str = ""

    max_agent_steps: int = 30
    max_action_retries: int = 3

    allow_external_navigation: bool = False
    allowed_domains: str = "localhost,127.0.0.1"

    require_confirmation_for_sensitive_actions: bool = True

    enable_ocr: bool = True
    enable_presidio: bool = False

    ocr_cache: bool = True
    perception_cache: bool = True

    log_level: str = "INFO"
    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    test_sites_port: int = 3000

    # Local trust boundary settings
    visilite_api_token: str = ""
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    allowed_extension_ids: str = ""
    allow_chrome_extension_origins: bool = True

    # Opt-in Voice Mode settings
    voice_enabled: bool = False
    voice_provider: str = "disabled"  # disabled | local_whisper | hosted_whisper
    voice_hosted_opt_in: bool = False
    voice_api_key: str = ""
    voice_model: str = "base.en"
    voice_hosted_endpoint: str = "https://api.openai.com/v1/audio/transcriptions"
    voice_max_bytes: int = 5 * 1024 * 1024
    voice_max_duration_seconds: int = 30
    voice_timeout_seconds: int = 30
    voice_allowed_mime_types: str = "audio/webm,audio/ogg,audio/wav,audio/x-wav,audio/mpeg,audio/mp4"

    @property
    def voice_allowed_mime_list(self) -> list[str]:
        return [m.strip().lower() for m in self.voice_allowed_mime_types.split(",") if m.strip()]

    @property
    def allowed_domain_list(self) -> list[str]:
        return [d.strip().lower() for d in self.allowed_domains.split(",") if d.strip()]

    @property
    def cors_origin_list(self) -> list[str]:
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        for ext_id in self.allowed_extension_ids.split(","):
            cleaned = ext_id.strip()
            if cleaned:
                origins.append(f"chrome-extension://{cleaned}")
        return origins

    @property
    def extension_origin_regex(self) -> str | None:
        if self.allowed_extension_ids.strip():
            return None
        if self.allow_chrome_extension_origins:
            return r"^chrome-extension://[a-p]{32}$"
        return None


settings = Settings()
