context("Test ML-DSA formats")

if(isTRUE(openssl_config()$mldsa)){

# Key and signatures were generated with the OpenSSL 3.5+ CLI
sk1 <- read_key("../keys/id_mldsa")
pk1 <- read_pubkey("../keys/id_mldsa.pub")

test_that("reading keys", {
  expect_s3_class(sk1, "mldsa")
  expect_s3_class(pk1, "mldsa")
  sk2 <- read_key("../keys/id_mldsa.pw", password = "test")
  expect_equal(sk1, sk2)
  expect_equal(pk1, as.list(sk1)$pubkey)
  expect_error(read_key("../keys/id_mldsa.pw", password = NULL), "bad|empty")
})

test_that("key info", {
  info <- as.list(pk1)
  expect_equal(info$type, "mldsa")
  expect_equal(info$size, 192)
  expect_equal(info$data$variant, "ML-DSA-65")
  expect_length(info$data$pubkey, 1952)
  expect_length(as.list(sk1)$data$key, 4032)
  expect_equal(fingerprint(sk1), fingerprint(pk1))
})

test_that("signatures", {
  msg <- readBin("../keys/message", raw(), 100)

  # Verify signatures from the CLI
  sig <- readBin("../keys/message.sig.mldsa.raw", raw(), 5000)
  expect_true(signature_verify(msg, sig, NULL, pk1))
  sig <- readBin("../keys/message.sig.mldsa.sha256", raw(), 5000)
  expect_true(signature_verify(msg, sig, sha256, pk1))

  # Roundtrip
  sig <- signature_create(msg, NULL, sk1)
  expect_true(signature_verify(msg, sig, NULL, pk1))
  sig <- signature_create(msg, sha256, sk1)
  expect_true(signature_verify(msg, sig, sha256, pk1))
  expect_error(signature_verify(msg[-1], sig, sha256, pk1), "incorrect")
})

test_that("roundtrip pem/der format", {
  expect_equal(pk1, read_pubkey(write_pem(pk1)))
  expect_equal(sk1, read_key(write_pem(sk1, password = NULL)))
  expect_equal(sk1, read_key(write_pem(sk1, password = "test"), password = "test"))
  expect_equal(pk1, read_pubkey(write_der(pk1), der = TRUE))
  expect_equal(sk1, read_key(write_der(sk1), der = TRUE))
})

test_that("mldsa_keygen works", {
  for(variant in c("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")){
    key <- mldsa_keygen(variant)
    expect_s3_class(key, "mldsa")
    expect_equal(as.list(key)$data$variant, variant)
    sig <- signature_create(serialize(iris, NULL), sha256, key)
    expect_true(signature_verify(serialize(iris, NULL), sig, sha256, key$pubkey))
  }
  expect_equal(as.list(mldsa_keygen("ML-DSA-44"))$size, 128)
  expect_equal(as.list(mldsa_keygen("ML-DSA-87"))$size, 256)
})

rm(sk1, pk1)

} else {
  cat("ML-DSA not supported")
}
