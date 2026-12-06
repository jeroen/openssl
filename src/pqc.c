#include <Rinternals.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include "utils.h"
#include "compatibility.h"

/* Post-quantum ML-DSA (FIPS 204) and ML-KEM (FIPS 203) keys, OpenSSL 3.5+ */

SEXP R_keygen_pqc(SEXP variant){
#if defined(HAS_MLDSA) || defined(HAS_MLKEM)
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, CHAR(STRING_ELT(variant, 0)), NULL);
  bail(!!ctx);
  bail(EVP_PKEY_keygen_init(ctx) > 0);
  EVP_PKEY *pkey = NULL;
  bail(EVP_PKEY_keygen(ctx, &pkey) > 0);
  unsigned char *buf = NULL;
  int len = i2d_PrivateKey(pkey, &buf);
  bail(len);
  EVP_PKEY_free(pkey);
  EVP_PKEY_CTX_free(ctx);
  SEXP res = Rf_allocVector(RAWSXP, len);
  memcpy(RAW(res), buf, len);
  OPENSSL_free(buf);
  return res;
#else
  Rf_error("%s requires OpenSSL 3.5 or newer.", CHAR(STRING_ELT(variant, 0)));
#endif
}

SEXP R_pqc_variant(SEXP input){
#if defined(HAS_MLDSA) || defined(HAS_MLKEM)
  const unsigned char *ptr = RAW(input);
  EVP_PKEY *pkey = d2i_PUBKEY(NULL, &ptr, LENGTH(input));
  bail(!!pkey);
  SEXP res = Rf_mkString(EVP_PKEY_get0_type_name(pkey));
  EVP_PKEY_free(pkey);
  return res;
#else
  Rf_error("Post-quantum keys require OpenSSL 3.5 or newer.");
#endif
}

SEXP R_kem_encapsulate(SEXP pubkey){
#ifdef HAS_MLKEM
  const unsigned char *ptr = RAW(pubkey);
  EVP_PKEY *pkey = d2i_PUBKEY(NULL, &ptr, LENGTH(pubkey));
  bail(!!pkey);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
  bail(!!ctx);
  bail(EVP_PKEY_encapsulate_init(ctx, NULL) > 0);
  size_t ctlen = 0, secretlen = 0;
  bail(EVP_PKEY_encapsulate(ctx, NULL, &ctlen, NULL, &secretlen) > 0);
  SEXP res = PROTECT(Rf_allocVector(VECSXP, 2));
  SET_VECTOR_ELT(res, 0, Rf_allocVector(RAWSXP, secretlen));
  SET_VECTOR_ELT(res, 1, Rf_allocVector(RAWSXP, ctlen));
  bail(EVP_PKEY_encapsulate(ctx, RAW(VECTOR_ELT(res, 1)), &ctlen, RAW(VECTOR_ELT(res, 0)), &secretlen) > 0);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  UNPROTECT(1);
  return res;
#else
  Rf_error("ML-KEM requires OpenSSL 3.5 or newer.");
#endif
}

SEXP R_kem_decapsulate(SEXP ciphertext, SEXP key){
#ifdef HAS_MLKEM
  BIO *mem = BIO_new_mem_buf(RAW(key), LENGTH(key));
  EVP_PKEY *pkey = d2i_PrivateKey_bio(mem, NULL);
  BIO_free(mem);
  bail(!!pkey);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
  bail(!!ctx);
  bail(EVP_PKEY_decapsulate_init(ctx, NULL) > 0);
  size_t secretlen = 0;
  bail(EVP_PKEY_decapsulate(ctx, NULL, &secretlen, RAW(ciphertext), LENGTH(ciphertext)) > 0);
  SEXP res = PROTECT(Rf_allocVector(RAWSXP, secretlen));
  bail(EVP_PKEY_decapsulate(ctx, RAW(res), &secretlen, RAW(ciphertext), LENGTH(ciphertext)) > 0);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  UNPROTECT(1);
  return res;
#else
  Rf_error("ML-KEM requires OpenSSL 3.5 or newer.");
#endif
}
