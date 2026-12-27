use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use std::path::Path;

#[test]
fn layer_answers_match_the_serial_walker() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    for name in ["image.tar.zst", "image-layers.tar.zst"] {
        let path = corpus.join(name);
        let limits = Limits::default();
        let mut serial = Cryptography::new([]);
        let old = walk::artifact(&path, name, &mut [&mut serial], limits);
        assert!(old["images"]
            .as_array()
            .is_some_and(|images| !images.is_empty()));

        let mut layers = Cryptography::new([]);
        let new = walk::artifact_layers(&path, name, &mut layers, limits);
        assert_eq!(
            serde_json::to_vec(&old).unwrap(),
            serde_json::to_vec(&new).unwrap(),
            "{name}"
        );
    }
}
