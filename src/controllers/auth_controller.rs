//auth_controller.rs
// db = agenda_kegiatan.users
use crate::{
    auth,
    models::user::{User, UserProfile},
};
use actix_web::{
    Error, HttpRequest, HttpResponse, Responder,
    cookie::{Cookie, SameSite, time::Duration},
    get, post, web,
};
use bcrypt::{DEFAULT_COST, verify};
use mail_send::mail_builder::MessageBuilder;
use mail_send::{Credentials, SmtpClientBuilder};
use reqwest::Client;
use serde::Deserialize;
use serde_json::json;
use sqlx::MySqlPool;
use std::env;
use uuid::Uuid;

#[get("/api/user")]
pub async fn get_user(req: HttpRequest, pool: web::Data<MySqlPool>) -> Result<HttpResponse, Error> {
    let claims = auth::verify_jwt(&req).map_err(|e| {
        log::error!("Verify JWT failed: {}", e);
        actix_web::error::ErrorUnauthorized(e.to_string())
    })?;

    let user = sqlx
        ::query_as::<_, UserProfile>(
            "SELECT id, name, email, role, address, avatar, phone, created_at FROM users WHERE email = ?"
        )
        .bind(&claims.sub)
        .fetch_one(pool.get_ref()).await
        .map_err(|e| {
            log::error!("Gagal mengambil data pengguna: {:?}", e);
            actix_web::error::ErrorInternalServerError("Gagal mengambil data pengguna")
        })?;

    let user_response = json!({
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role,
        "address": user.address.unwrap_or_default(),
        "avatar": user.avatar.unwrap_or_default(),
        "phone": user.phone.unwrap_or_default(),
        "created_at": user.created_at,
    });

    Ok(HttpResponse::Ok().json(user_response))
}
//==============================login====================================================================

// ---- Payload dari Frontend (JSON) ----
#[derive(Deserialize)]
pub struct LoginPayload {
    pub email: String,
    pub password: String,
    #[serde(rename = "recaptchaToken")]
    pub recaptcha_token: String,
}

#[derive(Deserialize)]
struct RecaptchaResponse {
    success: bool,
    #[serde(default)]
    score: f32,
}

#[post("/api/login")]
pub async fn login(
    pool: web::Data<MySqlPool>,
    payload: web::Json<LoginPayload>,
) -> Result<impl Responder, Error> {
    let email = payload.email.trim();
    let password = payload.password.trim();

    if email.is_empty() || password.is_empty() {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "status":"error","message":"Email atau password kosong"
        })));
    }

    // ---- reCAPTCHA ----
    let secret_key = env::var("RECAPTCHA_SECRET_KEY")
        .map_err(|_| actix_web::error::ErrorInternalServerError("RECAPTCHA_SECRET_KEY not set"))?;
    if payload.recaptcha_token.trim().is_empty() {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "status":"error","message":"Token reCAPTCHA tidak ditemukan"
        })));
    }
    let resp_text = Client::new()
        .post("https://www.google.com/recaptcha/api/siteverify")
        .form(&[
            ("secret", secret_key.as_str()),
            ("response", payload.recaptcha_token.as_str()),
        ])
        .send()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?
        .text()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let rec: RecaptchaResponse =
        serde_json::from_str(&resp_text).map_err(actix_web::error::ErrorInternalServerError)?;
    if !rec.success || rec.score < 0.5 {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "status":"error","message":"Verifikasi reCAPTCHA gagal/bot"
        })));
    }

    // ---- Ambil user ----
    let user = sqlx::query_as::<_, User>(
        r#"SELECT id, avatar, name, password, email, role, address, phone, email_verified_at, remember_token, created_at FROM users WHERE email = ? LIMIT 1"#,
    )
    .bind(email)
    .fetch_optional(pool.get_ref())
    .await
    .map_err(|e| {
        log::error!("DB error get user: {:?}", e);
        actix_web::error::ErrorInternalServerError("DB error")
    })?
    .ok_or_else(|| actix_web::error::ErrorUnauthorized("Email tidak terdaftar"))?;

    // ---- Verifikasi password ----
    let ok = verify(password, &user.password).map_err(|e| {
        log::error!("bcrypt verify: {:?}", e);
        actix_web::error::ErrorInternalServerError("Verify error")
    })?;

    if !ok {
        return Err(actix_web::error::ErrorUnauthorized(
            "Kredensial tidak valid",
        ));
    }
    let row = sqlx::query_as::<_, (i32, String, String)>(
        "SELECT id, password, role FROM users WHERE email=? LIMIT 1",
    )
    .bind(&payload.email)
    .fetch_one(pool.get_ref())
    .await
    .map_err(actix_web::error::ErrorUnauthorized)?;

    if !bcrypt::verify(&payload.password, &row.1).map_err(actix_web::error::ErrorUnauthorized)? {
        return Err(actix_web::error::ErrorUnauthorized("Password salah"));
    }

    let token = auth::generate_jwt(&user).map_err(|e| {
        log::error!("Gagal menghasilkan JWT: {:?}", e);
        actix_web::error::ErrorInternalServerError("Gagal menghasilkan token")
    })?;

    let access_cookie = Cookie::build("access_token", token.clone())
        .path("/")
        .http_only(true)
        .secure(false) // false untuk development (HTTP)
        .same_site(SameSite::Lax) // Lax untuk cross-origin
        .max_age(Duration::days(4))
        .finish();

    Ok(HttpResponse::Ok().cookie(access_cookie).json(json!({
        "message": "Berhasil login",
        "role": user.role,
    })))
}

#[derive(Deserialize)]
pub struct ForgotPasswordRequest {
    pub email: String,
    #[serde(rename = "recaptchaToken")]
    pub recaptcha_token: String,
}

#[derive(Deserialize)]
pub struct ResetPasswordRequest {
    pub token: String,
    pub new_password: String,
    pub confirm_password: String,
    #[serde(rename = "recaptchaToken")]
    pub recaptcha_token: String,
}

#[post("/api/forgot-password")]
pub async fn forgot_password(
    pool: web::Data<MySqlPool>,
    payload: web::Json<ForgotPasswordRequest>,
) -> Result<impl Responder, Error> {
    let email = payload.email.trim().to_lowercase();

    if email.is_empty() {
        return Ok(HttpResponse::BadRequest().json(json!({
            "status": "error",
            "message": "Email harus diisi"
        })));
    }

    // Verifikasi reCAPTCHA
    let secret_key = env::var("RECAPTCHA_SECRET_KEY")
        .map_err(|_| actix_web::error::ErrorInternalServerError("RECAPTCHA_SECRET_KEY not set"))?;

    if payload.recaptcha_token.trim().is_empty() {
        return Ok(HttpResponse::BadRequest().json(json!({
            "status": "error",
            "message": "Token reCAPTCHA tidak ditemukan"
        })));
    }

    let client = Client::new();
    let verify_url = "https://www.google.com/recaptcha/api/siteverify";

    let response = client
        .post(verify_url)
        .form(&[
            ("secret", secret_key.as_str()),
            ("response", payload.recaptcha_token.as_str()),
        ])
        .send()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;

    let recaptcha_response: RecaptchaResponse = response
        .json()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;

    if !recaptcha_response.success || recaptcha_response.score < 0.5 {
        return Ok(HttpResponse::Forbidden().json(json!({
            "status": "error",
            "message": "Verifikasi reCAPTCHA gagal"
        })));
    }

    // Cek apakah email terdaftar
    let user: Option<User> = sqlx::query_as::<_, User>(
        "SELECT id, name, email, role, password, address, avatar, phone, email_verified_at, remember_token, created_at FROM users WHERE email = ?"
    )
    .bind(&email)
    .fetch_optional(pool.get_ref())
    .await
    .map_err(|e| {
        log::error!("Database error checking email: {}", e);
        actix_web::error::ErrorInternalServerError("Database error")
    })?;

    // Untuk keamanan, selalu return success meskipun email tidak ditemukan
    if user.is_none() {
        log::info!("Forgot password request for non-existent email: {}", email);
        return Ok(HttpResponse::Ok().json(json!({
            "status": "success",
            "message": "Jika email terdaftar, tautan reset password akan dikirim"
        })));
    }

    let user = user.unwrap();

    // Generate reset token
    let reset_token = Uuid::new_v4().to_string();
    let token_expires = chrono::Utc::now() + chrono::Duration::hours(1); // Token berlaku 1 jam

    // Simpan token ke database
    sqlx::query("INSERT INTO password_reset_tokens (email, token, expires_at) VALUES (?, ?, ?)")
        .bind(&email)
        .bind(&reset_token)
        .bind(token_expires)
        .execute(pool.get_ref())
        .await
        .map_err(|e| {
            log::error!("Failed to save reset token: {}", e);
            actix_web::error::ErrorInternalServerError("Gagal menyimpan token reset")
        })?;

    // Kirim email reset password
    let reset_url = format!(
        "{}/reset-password/{}",
        env::var("FRONTEND_URL").unwrap_or_else(|_| "https://dppi.bpip.go.id".into()),
        reset_token
    );

    let email_result = send_reset_password_email(&user.email, &user.name, &reset_url).await;

    if let Err(e) = email_result {
        log::error!("Failed to send reset password email: {}", e);
        // Tetap return success untuk keamanan
    }

    Ok(HttpResponse::Ok().json(json!({
        "status": "success",
        "message": "Jika email terdaftar, tautan reset password akan dikirim"
    })))
}

#[post("/api/reset-password")]
pub async fn reset_password(
    pool: web::Data<MySqlPool>,
    payload: web::Json<ResetPasswordRequest>,
) -> Result<impl Responder, Error> {
    let data = payload.into_inner();

    // Validasi input
    if data.new_password != data.confirm_password {
        return Ok(HttpResponse::BadRequest().json(json!({
            "status": "error",
            "message": "Password baru dan konfirmasi password tidak sama"
        })));
    }

    if data.new_password.len() < 6 {
        return Ok(HttpResponse::BadRequest().json(json!({
            "status": "error",
            "message": "Password minimal 6 karakter"
        })));
    }

    // Verifikasi reCAPTCHA
    let secret_key = env::var("RECAPTCHA_SECRET_KEY")
        .map_err(|_| actix_web::error::ErrorInternalServerError("RECAPTCHA_SECRET_KEY not set"))?;

    if data.recaptcha_token.trim().is_empty() {
        return Ok(HttpResponse::BadRequest().json(json!({
            "status": "error",
            "message": "Token reCAPTCHA tidak ditemukan"
        })));
    }

    let client = Client::new();
    let verify_url = "https://www.google.com/recaptcha/api/siteverify";

    let response = client
        .post(verify_url)
        .form(&[
            ("secret", secret_key.as_str()),
            ("response", data.recaptcha_token.as_str()),
        ])
        .send()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;

    let recaptcha_response: RecaptchaResponse = response
        .json()
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;

    if !recaptcha_response.success || recaptcha_response.score < 0.5 {
        return Ok(HttpResponse::Forbidden().json(json!({
            "status": "error",
            "message": "Verifikasi reCAPTCHA gagal"
        })));
    }

    // Validasi token
    let token_record: Option<(String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT email, expires_at FROM password_reset_tokens WHERE token = ? AND used = false",
    )
    .bind(&data.token)
    .fetch_optional(pool.get_ref())
    .await
    .map_err(|e| {
        log::error!("Database error checking token: {}", e);
        actix_web::error::ErrorInternalServerError("Database error")
    })?;

    let (email, expires_at) = match token_record {
        Some(record) => record,
        None => {
            return Ok(HttpResponse::BadRequest().json(json!({
                "status": "error",
                "message": "Token reset password tidak valid atau sudah digunakan"
            })));
        }
    };

    // Cek expiry
    if chrono::Utc::now() > expires_at {
        return Ok(HttpResponse::BadRequest().json(json!({
            "status": "error",
            "message": "Token reset password sudah kadaluarsa"
        })));
    }

    // Hash password baru
    let hashed_password = bcrypt::hash(&data.new_password, DEFAULT_COST).map_err(|e| {
        log::error!("Failed to hash password: {}", e);
        actix_web::error::ErrorInternalServerError("Gagal mengenkripsi password")
    })?;

    // Update password user
    let result = sqlx::query(
        "UPDATE users SET password = ?, updated_at = CURRENT_TIMESTAMP WHERE email = ?",
    )
    .bind(&hashed_password)
    .bind(&email)
    .execute(pool.get_ref())
    .await
    .map_err(|e| {
        log::error!("Failed to update password: {}", e);
        actix_web::error::ErrorInternalServerError("Gagal mengupdate password")
    })?;

    if result.rows_affected() == 0 {
        return Ok(HttpResponse::BadRequest().json(json!({
            "status": "error",
            "message": "User tidak ditemukan"
        })));
    }

    // PERBAIKAN: Tandai token sebagai sudah digunakan (tanpa operator ?)
    let _ = sqlx::query("UPDATE password_reset_tokens SET used = true WHERE token = ?")
        .bind(&data.token)
        .execute(pool.get_ref())
        .await
        .map_err(|e| {
            log::error!("Failed to mark token as used: {}", e);
        });

    Ok(HttpResponse::Ok().json(json!({
        "status": "success",
        "message": "Password berhasil direset"
    })))
}
// Fungsi helper untuk mengirim email reset password
async fn send_reset_password_email(to: &str, name: &str, reset_url: &str) -> Result<(), String> {
    let app_name = env::var("APP_NAME").unwrap_or_else(|_| "DPPI".into());
    let from_name =
        env::var("SMTP_FROM_NAME").unwrap_or_else(|_| "Sekretariat DPPI BPIP RI".into());
    let from_addr =
        env::var("SMTP_FROM_ADDRESS").map_err(|_| "SMTP_FROM_ADDRESS missing".to_string())?;

    let host = env::var("SMTP_HOST").map_err(|_| "SMTP_HOST missing".to_string())?;
    let port: u16 = env::var("SMTP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(587);
    let user = env::var("SMTP_USER").map_err(|_| "SMTP_USER missing".to_string())?;
    let pass = env::var("SMTP_PASS").map_err(|_| "SMTP_PASS missing".to_string())?;
    let enc = env::var("SMTP_ENCRYPTION")
        .unwrap_or_else(|_| "STARTTLS".into())
        .to_uppercase();

    let subject = format!("[{}] Reset Password", app_name);

    let text = format!(
        "Halo, {name}\n\n\
        Anda menerima email ini karena meminta reset password untuk akun Anda.\n\n\
        Silakan klik tautan berikut untuk reset password (berlaku 1 jam):\n\
        {reset_url}\n\n\
        Jika Anda tidak meminta reset password, abaikan email ini.\n\n\
        — Tim {app_name}"
    );

    let html = format!(
        r#"<div style="font-family:Arial,sans-serif; max-width:600px; margin:0 auto;">
            <h1 style="color:#2c5aa0; text-align:center;">SALAM PANCASILA</h1>
            <h2 style="color:#333;">Halo, {name}</h2>

            <p>Anda menerima email ini karena meminta reset password untuk akun Anda.</p>

            <div style="text-align:center; margin:30px 0;">
                <a href="{reset_url}" style="background-color:#2c5aa0; color:white; padding:12px 24px; text-decoration:none; border-radius:4px; display:inline-block;">
                    Reset Password
                </a>
            </div>

            <p style="color:#666; font-size:14px;">
                Tautan ini berlaku selama 1 jam.<br>
                Jika Anda tidak meminta reset password, abaikan email ini.
            </p>

            <p style="margin-top:30px;">Terima kasih.<br>— Tim {app_name}</p>

            <div style="margin-top:30px; padding:15px; background:#f8f9fa; border:1px solid #e9ecef; border-radius:5px; text-align:center; font-size:12px; color:#6c757d;">
                <p style="margin:0;">
                    <strong>📧 EMAIL NO-REPLY</strong><br>
                    Email ini dikirim secara otomatis oleh sistem. <br>
                    <strong>Mohon untuk tidak membalas email ini.</strong><br>
                    Jika Anda membutuhkan bantuan, silakan hubungi administrator.
                </p>
            </div>
        </div>"#,
        name = name,
        reset_url = reset_url,
        app_name = app_name
    );

    let message = MessageBuilder::new()
        .from((from_name.as_str(), from_addr.as_str()))
        .to((name, to))
        .subject(subject)
        .text_body(text)
        .html_body(html);

    let mut client_builder = SmtpClientBuilder::new(host.as_str(), port)
        .credentials(Credentials::new(user.as_str(), pass.as_str()));

    client_builder = match enc.as_str() {
        "SSL" | "SMTPS" => client_builder.implicit_tls(true),
        "PLAIN" | "NONE" => client_builder.implicit_tls(false),
        _ => client_builder.implicit_tls(false),
    };

    client_builder
        .connect()
        .await
        .map_err(|e| format!("Failed to connect to SMTP server: {}", e))?
        .send(message)
        .await
        .map_err(|e| format!("Failed to send reset password email: {}", e))?;

    Ok(())
}

#[post("/api/logout")]
pub async fn logout() -> Result<impl Responder, Error> {
    // ✅ FIXED LOGOUT COOKIE (harus sama persis dengan login)
    let access_cookie = Cookie::build("access_token", "")
        .path("/")
        .http_only(true)
        .secure(false)
        .same_site(SameSite::Lax)
        // .domain("127.0.0.1")
        .max_age(Duration::seconds(0))
        .finish();

    Ok(HttpResponse::Ok()
        .cookie(access_cookie)
        .json(json!({ "message": "Berhasil logout" })))
}
