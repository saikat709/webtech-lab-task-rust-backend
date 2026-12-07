use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rand::Rng;

pub fn generate_token() -> String {
    let bytes: [u8; 16] = rand::thread_rng().r#gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub async fn send_email(to: &str, subject: &str, body: &str) -> Result<(), String> {
    let gmail_user = std::env::var("GMAIL_USER")
        .map_err(|_| "GMAIL_USER is not set".to_string())?;
    let gmail_app_password = std::env::var("GMAIL_APP_PASSWORD")
        .map_err(|_| "GMAIL_APP_PASSWORD is not set".to_string())?;

    if gmail_user.trim().is_empty() || gmail_app_password.trim().is_empty() {
        return Err("GMAIL_USER and GMAIL_APP_PASSWORD must not be empty".to_string());
    }

    let email = Message::builder()
        .from(
            gmail_user
                .parse()
                .map_err(|e| format!("Invalid sender address: {e}"))?,
        )
        .to(to
            .parse()
            .map_err(|e| format!("Invalid recipient address: {e}"))?)
        .subject(subject)
        .body(body.to_string())
        .map_err(|e| format!("Failed to build email: {e}"))?;

    let creds = Credentials::new(gmail_user, gmail_app_password);
    let mailer = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay("smtp.gmail.com")
        .map_err(|e| format!("Failed to create SMTP transport: {e}"))?
        .credentials(creds)
        .build();

    mailer
        .send(email)
        .await
        .map_err(|e| format!("Failed to send email: {e}"))?;

    Ok(())
}
