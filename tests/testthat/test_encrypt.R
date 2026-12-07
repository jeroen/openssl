context("Test RSA encryption")

test_that("rsa decrypt", {
  key <- read_key("../keys/id_rsa")
  msg <- readBin("../keys/message", raw(), 1000)
  ct <- readBin("../keys/message.rsa.crypt", raw(), 1000)
  expect_equal(msg ,rsa_decrypt(ct, key))
})

test_that("encrypt with various rsa key sizes", {
  for(size in c(1024, 2048, 4096)){
    key <- rsa_keygen(size)
    pubkey <- as.list(key)$pubkey
    msg <- rand_bytes(size / 10)
    ct <- rsa_encrypt(msg, pubkey)
    expect_equal(msg, rsa_decrypt(ct, key))
    bigmsg <- rand_bytes(size / 8)
    expect_error(rsa_encrypt(bigmsg, pubkey), "too large")
  }
})

test_that("envelopes with various rsa key sizes", {
  for(size in c(1024, 2048, 4096)){
    key <- rsa_keygen(size)
    pubkey <- as.list(key)$pubkey
    msg <- serialize(iris, NULL)
    out <- encrypt_envelope(msg, pubkey)
    orig <- decrypt_envelope(out$data, out$iv, out$session, key)
    expect_equal(msg, orig)
    # Legacy cbc format
    out <- encrypt_envelope(msg, pubkey, cipher = "cbc")
    expect_length(out$iv, 16)
    orig <- decrypt_envelope(out$data, out$iv, out$session, key, cipher = "cbc")
    expect_equal(msg, orig)
  }
})

test_that("rsa envelopes default to gcm", {
  key <- rsa_keygen()
  msg <- serialize(iris, NULL)
  out <- encrypt_envelope(msg, key$pubkey)
  expect_length(out$iv, 12)
  expect_length(out$data, length(msg) + 16)
  expect_equal(decrypt_envelope(out$data, out$iv, out$session, key), msg)
  expect_equal(decrypt_envelope(out$data, out$iv, out$session, key, cipher = "gcm"), msg)
  expect_error(decrypt_envelope(out$data, out$iv, out$session, rsa_keygen()))
  expect_error(decrypt_envelope(out$data, out$iv, out$session, key, cipher = "cbc"))
  bad <- out$data
  bad[1] <- xor(bad[1], as.raw(1))
  expect_error(decrypt_envelope(bad, out$iv, out$session, key))
  expect_error(encrypt_envelope(msg, key$pubkey, cipher = "ecb"))
  expect_error(encrypt_envelope(msg, ec_keygen()$pubkey), "RSA or ML-KEM")
})
