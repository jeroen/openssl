#include <Rinternals.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include "utils.h"
#include "compatibility.h"

SEXP R_keygen_mldsa(SEXP variant){
#ifdef HAS_MLDSA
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
  Rf_error("ML-DSA requires OpenSSL 3.5 or newer.");
#endif
}

SEXP R_mldsa_variant(SEXP input){
#ifdef HAS_MLDSA
  const unsigned char *ptr = RAW(input);
  EVP_PKEY *pkey = d2i_PUBKEY(NULL, &ptr, LENGTH(input));
  bail(!!pkey);
  SEXP res = Rf_mkString(EVP_PKEY_get0_type_name(pkey));
  EVP_PKEY_free(pkey);
  return res;
#else
  Rf_error("ML-DSA requires OpenSSL 3.5 or newer.");
#endif
}
