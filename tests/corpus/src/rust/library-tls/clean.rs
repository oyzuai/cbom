mod project {
    pub struct Client;

    impl Client {
        pub fn open(_: &str) {}
    }
}

async fn clients() -> Result<(), Box<dyn std::error::Error>> {
    project::Client::open("rediss://example.org/#insecure");
    let _socket = tokio_tungstenite::connect_async("ws://example.org").await?;
    let _redis = redis::Client::open("redis://example.org")?;
    let _mailer = lettre::SmtpTransport::builder_dangerous("example.org").build();
    let _mqtt = rumqttc::MqttOptions::new("fixture", "example.org", 1883);
    Ok(())
}
