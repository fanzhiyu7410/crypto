#include "cryptolib.h"
#include "common/random.h"

const char *crypto_version(void)
{
    return CRYPTOLIB_VERSION_STRING;
}

const char *crypto_status_string(int status)
{
    switch (status) {
    case CryptoOK:              return "ok";
    case CryptoErrParam:        return "invalid parameter";
    case CryptoErrSize:         return "buffer too small or invalid length";
    case CryptoErrAlgo:         return "algorithm does not support this operation";
    case CryptoErrPadding:      return "invalid padding";
    case CryptoErrAuth:         return "authentication failed";
    case CryptoErrKey:          return "invalid key";
    case CryptoErrFormat:       return "invalid key or data format";
    case CryptoErrRandom:       return "random number generator failed";
    case CryptoErrInternal:     return "internal error";
    case CryptoErrNotSupported: return "not supported";
    case CryptoErrBuffer:       return "message too long or buffer overflow";
    default:                    return "unknown error";
    }
}

int crypto_random(void *buf, size_t len)
{
    if (buf == NULL && len != 0)
        return CryptoErrParam;
    return cl_random_bytes(buf, len);
}
