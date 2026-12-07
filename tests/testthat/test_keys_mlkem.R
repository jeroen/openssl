context("Test ML-KEM formats")

if(isTRUE(openssl_config()$mlkem)){

# Key and encapsulation were generated with the OpenSSL 3.5 CLI
sk1 <- read_key("../keys/id_mlkem")
pk1 <- read_pubkey("../keys/id_mlkem.pub")

test_that("reading keys", {
  expect_s3_class(sk1, "mlkem")
  expect_s3_class(pk1, "mlkem")
  sk2 <- read_key("../keys/id_mlkem.pw", password = "test")
  expect_equal(sk1, sk2)
  expect_equal(pk1, as.list(sk1)$pubkey)
  expect_error(read_key("../keys/id_mlkem.pw", password = NULL), "bad|empty")
})

test_that("key info", {
  info <- as.list(pk1)
  expect_equal(info$type, "mlkem")
  expect_equal(info$size, 192)
  expect_equal(info$data$variant, "ML-KEM-768")
  expect_length(info$data$pubkey, 1184)
  expect_equal(fingerprint(sk1), fingerprint(pk1))
})

test_that("decapsulate ciphertext from the CLI", {
  ct <- readBin("../keys/message.kem.mlkem", raw(), 5000)
  secret <- readBin("../keys/message.kem.mlkem.secret", raw(), 100)
  expect_equal(kem_decapsulate(ct, sk1), secret)
  expect_equal(kem_decapsulate(ct, "../keys/id_mlkem.pw", password = "test"), secret)

  # Implicit rejection: wrong ciphertext gives a different secret, not an error
  ct[1] <- xor(ct[1], as.raw(1))
  expect_false(identical(kem_decapsulate(ct, sk1), secret))
})

test_that("roundtrip pem/der format", {
  expect_equal(pk1, read_pubkey(write_pem(pk1)))
  expect_equal(sk1, read_key(write_pem(sk1, password = NULL)))
  expect_equal(sk1, read_key(write_pem(sk1, password = "test"), password = "test"))
  expect_equal(pk1, read_pubkey(write_der(pk1), der = TRUE))
  expect_equal(sk1, read_key(write_der(sk1), der = TRUE))
})

test_that("envelope encryption", {
  msg <- serialize(iris, NULL)
  out <- encrypt_envelope(msg, pk1)
  expect_length(out$iv, 12)
  expect_length(out$data, length(msg) + 16)
  expect_length(out$session, 1088)
  expect_equal(decrypt_envelope(out$data, out$iv, out$session, sk1), msg)
  # Wrong key (implicit rejection gives a random secret) or tampering must fail GCM auth
  expect_error(decrypt_envelope(out$data, out$iv, out$session, mlkem_keygen()))
  bad <- out$data
  bad[1] <- xor(bad[1], as.raw(1))
  expect_error(decrypt_envelope(bad, out$iv, out$session, sk1))
  expect_error(decrypt_envelope(out$data[1:10], out$iv, out$session, sk1), "too short")
  expect_error(encrypt_envelope(msg, mlkem_keygen("ML-KEM-512")$pubkey), NA)

  # Unauthenticated cbc is still available
  out <- encrypt_envelope(msg, pk1, cipher = "cbc")
  expect_length(out$iv, 16)
  expect_equal(decrypt_envelope(out$data, out$iv, out$session, sk1, cipher = "cbc"), msg)
})

test_that("mlkem_keygen works", {
  sizes <- c("ML-KEM-512" = 128, "ML-KEM-768" = 192, "ML-KEM-1024" = 256)
  for(variant in names(sizes)){
    key <- mlkem_keygen(variant)
    expect_s3_class(key, "mlkem")
    expect_equal(as.list(key)$data$variant, variant)
    expect_equal(as.list(key)$size, sizes[[variant]])
    out <- kem_encapsulate(key$pubkey)
    expect_length(out$secret, 32)
    expect_equal(kem_decapsulate(out$ciphertext, key), out$secret)
    env <- encrypt_envelope(serialize(iris, NULL), key$pubkey)
    expect_equal(decrypt_envelope(env$data, env$iv, env$session, key), serialize(iris, NULL))
  }
  expect_error(kem_encapsulate(rsa_keygen()$pubkey))
})

rm(sk1, pk1)

} else {
  cat("ML-KEM not supported")
}
