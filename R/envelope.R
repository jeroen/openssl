#' Envelope encryption
#'
#' An [envelope](https://wiki.openssl.org/index.php/EVP_Asymmetric_Encryption_and_Decryption_of_an_Envelope)
#' contains ciphertext along with an encrypted session key and optionally and initialization
#' vector. The [encrypt_envelope()] generates a random IV and session-key which is
#' used to encrypt the `data` with [`AES()`][openssl::aes_cbc] stream cipher. The
#' session key itself is encrypted using the given RSA key (see [rsa_encrypt()]) and
#' stored or sent along with the encrypted data. Each of these outputs is required to decrypt
#' the data with the corresponding private key.
#'
#' With a post-quantum ML-KEM key (see [mlkem_keygen()]) the session key is not
#' encrypted but derived with [kem_encapsulate()]: the `session` output then holds
#' the KEM ciphertext, from which the private key holder recovers the same session
#' key with [kem_decapsulate()].
#'
#' The `cipher` parameter selects the AES-256 mode used to encrypt the data. The
#' default depends on the key type: `"cbc"` for RSA keys (for compatibility with
#' earlier versions of this package) and `"gcm"` for ML-KEM keys. The same `cipher`
#' must be passed to `decrypt_envelope()`, because it is not stored in the envelope.
#'
#'  - `"cbc"`: AES-256-CBC with a 16 byte IV. The data is not authenticated, so
#'    decryption with the wrong key or of modified data may fail with an error
#'    or may return garbage. With RSA the session key is encrypted with PKCS #1 v1.5
#'    padding, as in OpenSSL's `EVP_SealInit()`.
#'  - `"gcm"`: authenticated AES-256-GCM with a 12 byte IV. The 16 byte
#'    authentication tag is appended to the encrypted `data`, i.e. the last 16 bytes
#'    of `data` are the tag. Decryption fails if the key is wrong or the data was
#'    modified. With RSA the session key is encrypted with OAEP padding
#'    (`rsa_encrypt(key, pubkey, oaep = TRUE)`).
#'
#' @useDynLib openssl R_envelope_encrypt
#' @aliases envelope
#' @references <https://wiki.openssl.org/index.php/EVP_Asymmetric_Encryption_and_Decryption_of_an_Envelope>
#' @export
#' @rdname encrypt_envelope
#' @inheritParams signature_create
#' @param iv raw vector returned by `encrypt_envelope` (16 bytes for CBC, 12 bytes for GCM).
#' @param session raw vector with encrypted session key as returned by `encrypt_envelope`.
#' @param cipher either `"cbc"` or `"gcm"`, see details. If `NULL` the default
#' depends on the key type: `"cbc"` for RSA and `"gcm"` for ML-KEM.
#' @examples # Requires RSA key
#' key <- rsa_keygen()
#' pubkey <- key$pubkey
#' msg <- serialize(iris, NULL)
#'
#' # Encrypt
#' out <- encrypt_envelope(msg, pubkey)
#' str(out)
#'
#' # Decrypt
#' orig <- decrypt_envelope(out$data, out$iv, out$session, key)
#' stopifnot(identical(msg, orig))
#'
#' # Authenticated encryption
#' out <- encrypt_envelope(msg, pubkey, cipher = "gcm")
#' orig <- decrypt_envelope(out$data, out$iv, out$session, key, cipher = "gcm")
#' stopifnot(identical(msg, orig))
encrypt_envelope <- function(data, pubkey = my_pubkey(), cipher = NULL){
  pk <- read_pubkey(pubkey)
  data <- path_or_raw(data)
  cipher <- envelope_cipher(cipher, pk)
  if(inherits(pk, "mlkem")){
    kem <- kem_encapsulate(pk)
    secret <- kem$secret
    session <- kem$ciphertext
  } else if(cipher == "gcm"){
    secret <- rand_bytes(32)
    session <- rsa_encrypt(secret, pk, oaep = TRUE)
  } else {
    out <- .Call(R_envelope_encrypt, data, pk)
    return(structure(out, names = c("iv", "session", "data")))
  }
  if(cipher == "gcm"){
    iv <- rand_bytes(12)
    out <- aes_gcm_encrypt(data, key = secret, iv = iv)
    # Append the 16 byte authentication tag to the ciphertext
    out <- c(as.vector(out), attr(out, "tag"))
  } else {
    iv <- rand_bytes(16)
    out <- as.vector(aes_cbc_encrypt(data, key = secret, iv = iv))
  }
  list(iv = iv, session = session, data = out)
}

#' @useDynLib openssl R_envelope_decrypt
#' @export
#' @rdname encrypt_envelope
decrypt_envelope <- function(data, iv, session, key = my_key(), password, cipher = NULL){
  sk <- read_key(key, password = password)
  stopifnot(is.raw(iv))
  stopifnot(is.raw(session))
  data <- path_or_raw(data)
  cipher <- envelope_cipher(cipher, sk)
  if(inherits(sk, "mlkem")){
    secret <- kem_decapsulate(session, sk)
  } else if(cipher == "gcm"){
    secret <- rsa_decrypt(session, sk, oaep = TRUE)
  } else {
    return(.Call(R_envelope_decrypt, data, iv, session, sk))
  }
  if(cipher == "gcm"){
    if(length(data) < 16)
      stop("Envelope data is too short to contain an authentication tag")
    n <- length(data)
    aes_gcm_decrypt(data[seq_len(n - 16)], key = secret, iv = iv, tag = data[(n - 15):n])
  } else {
    aes_cbc_decrypt(data, key = secret, iv = iv)
  }
}

envelope_cipher <- function(cipher, key){
  if(!inherits(key, c("rsa", "mlkem")))
    stop("Envelope encryption requires an RSA or ML-KEM key")
  if(is.null(cipher))
    return(if(inherits(key, "mlkem")) "gcm" else "cbc")
  match.arg(cipher, c("cbc", "gcm"))
}
