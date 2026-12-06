#' Key Encapsulation
#'
#' A key encapsulation mechanism (KEM) is a public key method to establish a
#' shared secret. The sender calls `kem_encapsulate()` with the public key of the
#' receiver, which returns a random `secret` along with a `ciphertext`. The
#' ciphertext is sent to the receiver, who recovers the same secret by calling
#' `kem_decapsulate()` with the corresponding private key. The secret can then be
#' used as a key for symmetric encryption, e.g. with [aes_gcm_encrypt()].
#'
#' Currently only post-quantum ML-KEM (FIPS 203) keys are supported, which require
#' OpenSSL 3.5 or newer, see [mlkem_keygen()]. For a high level interface that
#' encrypts data with a KEM, see [encrypt_envelope()].
#'
#' Note that ML-KEM decapsulation with a corrupted or wrong ciphertext does not raise
#' an error, but returns a different secret (implicit rejection), so subsequent
#' decryption of the data will fail.
#'
#' @export
#' @rdname kem
#' @name kem
#' @useDynLib openssl R_kem_encapsulate
#' @param pubkey public key or file path. See [read_pubkey()].
#' @param ciphertext raw vector with the `ciphertext` returned by `kem_encapsulate()`
#' @param key private key or file path. See [read_key()].
#' @param password string or a function to read protected keys. See [read_key()].
#' @examples if(isTRUE(openssl_config()$mlkem)){
#' key <- mlkem_keygen()
#' pubkey <- key$pubkey
#'
#' # Sender
#' out <- kem_encapsulate(pubkey)
#'
#' # Receiver
#' secret <- kem_decapsulate(out$ciphertext, key)
#' stopifnot(identical(secret, out$secret))
#' }
kem_encapsulate <- function(pubkey){
  pk <- read_pubkey(pubkey)
  stopifnot(inherits(pk, "mlkem"))
  out <- .Call(R_kem_encapsulate, pk)
  structure(out, names = c("secret", "ciphertext"))
}

#' @export
#' @rdname kem
#' @useDynLib openssl R_kem_decapsulate
kem_decapsulate <- function(ciphertext, key = my_key(), password = askpass){
  sk <- read_key(key, password = password)
  stopifnot(inherits(sk, "mlkem"))
  stopifnot(is.raw(ciphertext))
  .Call(R_kem_decapsulate, ciphertext, sk)
}
