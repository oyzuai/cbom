use hyper_rustls::HttpsConnectorBuilder as Connector;
use lettre::transport::smtp::client::TlsParameters;
use redis::Client as Redis;
use rumqttc::{MqttOptions, Transport};
use sqlx::mysql::MySqlPool;
use tonic::transport::Channel;

async fn clients() -> Result<(), Box<dyn std::error::Error>> {
    let _connector = Connector::new().with_webpki_roots().https_only().enable_http1().build();
    let _connector = hyper_tls::HttpsConnector::new();
    let _grpc = Channel::from_static("https://example.org").connect().await?;
    let _socket = tokio_tungstenite::connect_async(r"wss://example.org").await?;
    let _database = MySqlPool::connect("mysql://example.org/db?ssl-mode=REQUIRED").await?;
    let _mailer = lettre::SmtpTransport::starttls_relay("example.org")?.build();
    let _tls = TlsParameters::builder("example.org".to_owned())
        .dangerous_accept_invalid_hostnames(true)
        .build()?;
    let _redis = Redis::open("rediss://example.org/#insecure")?;
    let mut mqtt = MqttOptions::new("fixture", "example.org", 8883);
    mqtt.set_transport(Transport::tls_with_default_config());
    Ok(())
}
