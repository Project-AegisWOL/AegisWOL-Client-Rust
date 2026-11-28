use aegiswol_client::crypto::{
    build_aad, open_envelope, parse_outer_envelope, seal_envelope_with_nonce, Psk,
    AAD_POLL_REQUEST, AAD_POLL_RESPONSE, AAD_REPORT_REQUEST, AAD_REPORT_RESPONSE,
};
use aegiswol_client::validators::{
    b64_decode_strict, format_mac, parse_strict_json_object, parse_unicast_mac,
    validate_broadcast_ipv4, validate_client_id, validate_port, validate_task_id,
};
use aegiswol_client::wol::build_magic_packet;

// Self-contained AegisWOL v1 test vectors; this repository needs no sibling checkout.
const VECTOR_CLIENT_ID: &str = "home-router-01";
const VECTOR_PSK_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const VECTOR_C2S_NONCE: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const VECTOR_C2S_PLAINTEXT: &str = r#"{"v":1,"kind":"poll","challenge":"eyJ2IjoxLCJjaWQiOiJob21lLXJvdXRlci0wMSIsImlhdCI6MTc2MDAwMDAwMCwiZXhwIjoxNzYwMDAwMDMwLCJqdGkiOiJBU05GWjRtcnplOEJJMFZuaWF2Tjd3PT0iLCJiaWQiOiJFU0l6UkZWbWQ0aVpBS3E3ek4zdS93PT0ifQ==.80qAOy26WDfbAui1nr40N8TrxbI8+LI/dG73aqKK30k=","req_nonce":"qqqqqqqqqqqqqqqqqqqqqg==","ack_task_ids":["0b3c236d-9a0c-4f9c-9b1f-3dd54d8b228a"],"failures":[]}"#;
const VECTOR_C2S_CIPHERTEXT: &str = "H6oySDNjiJEjgCsj9puuftGQ/7xqq9wjGrHArCiIihcimezR0gBokCjOBpss0PRnli6sgzFeXsmAGHtAWkphi73Oc9nE2r9goz+vwLm/FJyIYG1r/xeYQxUHnO4kmHQE0lpmd2Nj4QBB0sK52WKZKNlYgdvMUqm/ZVpraND3wtFjb4D9xlkTwGMEJFoWRR81LmHIfNuhxFpkhE1McikSAcx9d8HoQOq9K7PChvPxP3mDpxHEXu51zCS71+2df8MpaYc/AW82Q0H+cfw1PzJEjm+zsAbhkAGDER+jVcjxMHduV+3vq2bHLG6a2dVM5GyuAK8vxztPrsLaqWLrN+zk52jk9geO0CYFlJyrkf67mWNq2BtcUwvbZ8XCnjnCvantQ3bYMKv3V3QXxx/yicwSkfiWllfEq9MplZ6/nm0vBe1yGIYk/r7aKEeWGFPxhqsjR5o0gTFsNsJo82pGM3yBsGc+3pun4CtZY3LB7z5QbfQ7s0FEstepoIKlKihBPQ==";

const VECTOR_S2C_PLAINTEXT: &str = r#"{"v":1,"kind":"poll_response","req_nonce":"qqqqqqqqqqqqqqqqqqqqqg==","next_challenge":"eyJ2IjoxLCJjaWQiOiJob21lLXJvdXRlci0wMSIsImlhdCI6MTc2MDAwMDAwNSwiZXhwIjoxNzYwMDAwMDM1LCJqdGkiOiIvdHk2bUhaVU1oRCszTHFZZGxReUVBPT0iLCJiaWQiOiJFU0l6UkZWbWQ0aVpBS3E3ek4zdS93PT0ifQ==.sl5CQP9Ieoj6YDz21qJYshqD6qzg82nVTOUOT1h8cx4=","ack_received":["0b3c236d-9a0c-4f9c-9b1f-3dd54d8b228a"],"tasks":[{"task_id":"db53ee66-3d13-4f0e-9740-6df9cf784ee7","action":"wake","mac":"aa:bb:cc:dd:ee:ff","broadcast_ipv4":"192.168.1.255","port":9,"attempt":1,"execute_within_ms":57000}]}"#;
const VECTOR_S2C_ENVELOPE: &str = r#"{"v":1,"client_id":"home-router-01","nonce":"DAsKCQgHBgUEAwIB","ciphertext":"yWixFH4/AuuQEzikmMDyaiN8M4PcIuwjaEHI6p/FlCAyKGlYI4eaND1S0pq3vHrsfptKBXGnZu3cEBIXCHikKXIr/tzXuX5o+/ikgW1Mi2vDl9xr5hXUqY1yp90d7uQs5Zqr+SeRSc/K4lgYezW7YCdxIiBSf3rxKxKnQDIX2PmvwsER/MFQ2e7yXLv9dRDauBc7QVvqi6ZdhNkF6K/EuSfcMdUsBc8BD2K9ZebBCA0DKV5S+H6VKIeXCm9Ubh5FLyToJ0G7pMVsNZuB6bXWWsiKI47WddyGrMHOnokGI9rNYslTy8VcmGoDQTmQ+sNkqVQlLNkfjZMZBLG75FTqLgsEi+l/dPrQ6wv3+WRpqoJ4WFYgkFBqvEJDTFKDJlw4RAjjt+OP2m1yD3kI6eCIkfb7ElCmlvLiyl7i6LZ2WoCDsqIWwiDqLkGYEkRvCz0mKeE6lmeHxOIjyxLZy/6PAC4kp2NkWJauPEzhFWsA6nw6AybH1xmyPKosCUgzUZJV+ofvMI0jz6wNfhT9ZXNMTooIbgh9hr3wBdgkS0E7EoQcyo9DQlbjwOVyYt8GXVvocDTGWU3NyHXphvZSEUnznIOVs2ZtQMQg87xeQExMzS2dVCxUCf/mJYqYhjxHicOdYOpvVi4hmPeJ2Suqqh3oC/R2vkj8AtQJAGkr47Xdnbsdm+aFF87stj2M2fnnWUS6MZoUHUcu/jcLkEZD/78zsHyaeEtkmvn14DZQ71S2H0hda8fY7Q=="}"#;

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn test_interop_vectors_bidirectional() {
    let psk = Psk::from_base64(VECTOR_PSK_B64).expect("valid psk");

    // 1. Verify exact AAD hex values
    assert_eq!(
        hex_encode(&build_aad(AAD_POLL_REQUEST, VECTOR_CLIENT_ID).unwrap()),
        "4145474953574f4c3100636c69656e742d706f6c6c2d7265717565737400686f6d652d726f757465722d3031"
    );
    assert_eq!(
        hex_encode(&build_aad(AAD_POLL_RESPONSE, VECTOR_CLIENT_ID).unwrap()),
        "4145474953574f4c3100636c69656e742d706f6c6c2d726573706f6e736500686f6d652d726f757465722d3031"
    );
    assert_eq!(
        hex_encode(&build_aad(AAD_REPORT_REQUEST, VECTOR_CLIENT_ID).unwrap()),
        "4145474953574f4c3100636c69656e742d7265706f72742d7265717565737400686f6d652d726f757465722d3031"
    );
    assert_eq!(
        hex_encode(&build_aad(AAD_REPORT_RESPONSE, VECTOR_CLIENT_ID).unwrap()),
        "4145474953574f4c3100636c69656e742d7265706f72742d726573706f6e736500686f6d652d726f757465722d3031"
    );

    // 2. Client -> Server deterministic seal matches vector byte-for-byte
    let sealed = seal_envelope_with_nonce(
        &psk,
        VECTOR_CLIENT_ID,
        AAD_POLL_REQUEST,
        VECTOR_C2S_PLAINTEXT.as_bytes(),
        VECTOR_C2S_NONCE,
    )
    .expect("seal succeeds");
    assert_eq!(sealed["v"], 1);
    assert_eq!(sealed["client_id"], VECTOR_CLIENT_ID);
    assert_eq!(sealed["nonce"], "AQIDBAUGBwgJCgsM");
    assert_eq!(sealed["ciphertext"], VECTOR_C2S_CIPHERTEXT);

    // 3. Server -> Client open matches vector plaintext byte-for-byte
    let s2c_env = parse_outer_envelope(VECTOR_S2C_ENVELOPE.as_bytes()).expect("parse s2c");
    let opened = open_envelope(&psk, &s2c_env, AAD_POLL_RESPONSE).expect("open s2c");
    assert_eq!(std::str::from_utf8(&opened).unwrap(), VECTOR_S2C_PLAINTEXT);
}

#[test]
fn test_vector_negative_cases() {
    let psk = Psk::from_base64(VECTOR_PSK_B64).unwrap();
    let c2s_json = serde_json::json!({
        "v": 1,
        "client_id": VECTOR_CLIENT_ID,
        "nonce": "AQIDBAUGBwgJCgsM",
        "ciphertext": VECTOR_C2S_CIPHERTEXT,
    });
    let c2s_env = parse_outer_envelope(&serde_json::to_vec(&c2s_json).unwrap()).unwrap();

    // Negative 1: Wrong AAD (report_request)
    assert!(open_envelope(&psk, &c2s_env, AAD_REPORT_REQUEST).is_err());

    // Negative 2: Wrong direction AAD (poll_response)
    assert!(open_envelope(&psk, &c2s_env, AAD_POLL_RESPONSE).is_err());

    // Negative 3: Modify envelope.client_id -> AEAD tag check MUST fail
    let mut tampered_cid = c2s_env.clone();
    tampered_cid.client_id = "other-router-02".into();
    assert!(open_envelope(&psk, &tampered_cid, AAD_POLL_REQUEST).is_err());

    // Negative 4: Truncate ciphertext by 1 byte -> MUST fail
    let mut truncated = c2s_env.clone();
    truncated.ciphertext.pop();
    assert!(open_envelope(&psk, &truncated, AAD_POLL_REQUEST).is_err());

    // Negative 5: 11-byte or 13-byte nonce -> MUST fail outer parsing
    let bad_nonce_11 = serde_json::json!({
        "v": 1,
        "client_id": VECTOR_CLIENT_ID,
        "nonce": "AQIDBAUGBwgJCgs=", // 11 bytes
        "ciphertext": VECTOR_C2S_CIPHERTEXT,
    });
    assert!(parse_outer_envelope(&serde_json::to_vec(&bad_nonce_11).unwrap()).is_err());

    let bad_nonce_13 = serde_json::json!({
        "v": 1,
        "client_id": VECTOR_CLIENT_ID,
        "nonce": "AQIDBAUGBwgJCgsMDQ==", // 13 bytes
        "ciphertext": VECTOR_C2S_CIPHERTEXT,
    });
    assert!(parse_outer_envelope(&serde_json::to_vec(&bad_nonce_13).unwrap()).is_err());

    // Negative 6: Unpadded / non-canonical Base64 -> MUST fail validation.
    // "AQIDBAUGBwgJCgs" is 15 chars and "AA" is a truncated encoding that
    // should have been "AA=="; both are rejected by the length rule. "AA=="
    // is the canonical encoding of a single zero byte and must be accepted.
    assert!(b64_decode_strict("AQIDBAUGBwgJCgs", None, None, None, None).is_err());
    assert!(b64_decode_strict("AA", None, None, None, None).is_err());
    assert_eq!(
        b64_decode_strict("AA==", None, Some(1), None, None).unwrap(),
        vec![0u8]
    );
    // Non-zero trailing padding bits: "AA==" is canonical for [0], "AB==" has non-zero unused bits
    assert!(b64_decode_strict("AB==", None, None, None, None).is_err());
}

#[test]
fn test_strict_json_and_validators() {
    // Reject duplicate JSON keys at top-level and nested
    assert!(parse_strict_json_object(br#"{"a":1,"a":2}"#).is_err());
    assert!(parse_strict_json_object(br#"{"nested":{"k":1,"k":2}}"#).is_err());
    assert!(parse_strict_json_object(br#"[1,2,3]"#).is_err());
    assert!(parse_strict_json_object(br#"{"v":1} trailing"#).is_err());

    // Extra or missing outer envelope keys
    let extra_key = serde_json::json!({
        "v": 1,
        "client_id": VECTOR_CLIENT_ID,
        "nonce": "AQIDBAUGBwgJCgsM",
        "ciphertext": VECTOR_C2S_CIPHERTEXT,
        "extra": true,
    });
    assert!(parse_outer_envelope(&serde_json::to_vec(&extra_key).unwrap()).is_err());

    // MAC normalization & unicast enforcement
    assert_eq!(
        format_mac(&parse_unicast_mac("AA:BB:CC:DD:EE:FF").unwrap()),
        "aa:bb:cc:dd:ee:ff"
    );
    assert_eq!(
        format_mac(&parse_unicast_mac("aa-bb-cc-dd-ee-ff").unwrap()),
        "aa:bb:cc:dd:ee:ff"
    );
    assert_eq!(
        format_mac(&parse_unicast_mac("aabbccddeeff").unwrap()),
        "aa:bb:cc:dd:ee:ff"
    );
    assert!(parse_unicast_mac("00:00:00:00:00:00").is_err());
    assert!(parse_unicast_mac("ff:ff:ff:ff:ff:ff").is_err());
    assert!(parse_unicast_mac("01:00:5e:00:00:01").is_err()); // multicast bit set

    // Broadcast IPv4 validation
    assert!(validate_broadcast_ipv4("255.255.255.255").is_ok());
    assert!(validate_broadcast_ipv4("192.168.1.255").is_ok());
    assert!(validate_broadcast_ipv4("10.0.0.255").is_ok());
    assert!(validate_broadcast_ipv4("192.168.1.10").is_err());
    assert!(validate_broadcast_ipv4("127.0.0.255").is_err());
    assert!(validate_broadcast_ipv4("224.0.0.255").is_err());
    assert!(validate_broadcast_ipv4("0.0.0.255").is_err());
    assert!(validate_broadcast_ipv4("240.0.0.255").is_err());
    assert!(validate_broadcast_ipv4(" 192.168.1.255").is_err());

    // Port, client_id & task_id validation
    assert_eq!(validate_port(9).unwrap(), 9);
    assert!(validate_port(0).is_err());
    assert!(validate_port(65536).is_err());
    assert!(validate_client_id("home-router-01").is_ok());
    assert!(validate_client_id("Home-Router").is_err());
    assert!(validate_client_id("-bad").is_err());
    assert!(validate_task_id("0b3c236d-9a0c-4f9c-9b1f-3dd54d8b228a").is_ok());
    // Client must match the server's lowercase-UUID task id grammar.
    assert!(validate_task_id("task:1.2_a-b").is_err());
    assert!(validate_task_id("0B3C236D-9A0C-4F9C-9B1F-3DD54D8B228A").is_err());
    assert!(validate_task_id("0b3c236d9a0c4f9c9b1f3dd54d8b228a").is_err());
    assert!(validate_task_id("").is_err());
    assert!(validate_task_id("bad task id").is_err());

    // Magic packet structure: 6x 0xFF + 16x MAC = 102 bytes
    let mac = parse_unicast_mac("aa:bb:cc:dd:ee:ff").unwrap();
    let pkt = build_magic_packet(mac);
    assert_eq!(pkt.len(), 102);
    assert_eq!(&pkt[0..6], &[0xFF; 6]);
    for i in 0..16 {
        assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
    }
}

#[cfg(feature = "tls")]
#[test]
fn test_tls_clock_plausibility_and_spki_pin() {
    use aegiswol_client::config::parse_tls_pin_sha256;
    use aegiswol_client::tls::{
        clock_is_plausible, effective_build_epoch, format_pin, spki_sha256, BUILD_EPOCH_SECS,
    };

    // Reproducible builds may pin SOURCE_DATE_EPOCH to 0. `auto` must still
    // treat a 1970 device clock as implausible via the plausible-clock floor.
    let epoch = effective_build_epoch();
    assert!(epoch > 0, "effective build epoch must never be 0");
    assert!(epoch >= BUILD_EPOCH_SECS);
    assert!(!clock_is_plausible(0, epoch));
    assert!(!clock_is_plausible(1_000_000, epoch));
    assert!(clock_is_plausible(epoch, epoch));

    // Minimal synthetic X.509 DER with a valid SPKI SEQUENCE at field index 5 (no version tag)
    // TBS = SEQUENCE { serial(INT 1), sig(SEQ), issuer(SEQ), validity(SEQ), subject(SEQ), spki(SEQ { NULL }) }
    let spki_der = [0x30u8, 0x02, 0x05, 0x00];
    let mut tbs = vec![
        0x02, 0x01, 0x01, // serialNumber
        0x30, 0x00, // signature
        0x30, 0x00, // issuer
        0x30, 0x00, // validity
        0x30, 0x00, // subject
    ];
    tbs.extend_from_slice(&spki_der);
    let mut cert = vec![0x30, (tbs.len() + 2) as u8, 0x30, tbs.len() as u8];
    cert.extend_from_slice(&tbs);

    let hash = spki_sha256(&cert).expect("spki extracted");
    let formatted = format_pin(&hash);
    assert!(formatted.starts_with("sha256//"));
    assert_eq!(parse_tls_pin_sha256(&formatted).unwrap(), hash);
}
