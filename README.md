# mexc-signed-request

A small, dependency-free Python implementation of MEXC's request-signing
scheme. It builds the signed JSON body and the headers (`authorization`,
`x-mxc-nonce`, `x-mxc-sign`) needed to authenticate a contract-API request.

> **Unofficial.** This project is not affiliated with, endorsed by, or supported
> by MEXC. Use it only with accounts and API keys you are authorised to use, and
> in line with MEXC's terms of service.

## Install

The module is a single file with no runtime dependencies. Copy
`mexc_signing.py` into your project, or install it:

```bash
pip install .
```

## Usage

```python
import mexc_signing

signed = mexc_signing.sign(
    api_key="your-api-key",
    params={"symbol": "BTC_USDT", "side": 1, "vol": 10},
)

print(signed.body)      # compact JSON, includes "ts"
print(signed.headers)   # authorization, content-type, x-mxc-nonce, x-mxc-sign
```

Send it with any HTTP client:

```python
import requests, mexc_signing

signed = mexc_signing.sign("your-api-key", {"symbol": "BTC_USDT"})
resp = requests.post("https://api.mexc.com/api/v1/private/order/submit",
                     data=signed.body, headers=signed.headers)
```

Or use the bundled standard-library helper, which returns
`(status_code, text)` and does not raise on HTTP errors:

```python
status, text = mexc_signing.post("your-api-key", url, {"symbol": "BTC_USDT"})
```

Pass `timestamp_ms=` to make a request reproducible (useful in tests).

## How the signature works

1. `auth = md5(api_key + timestamp_ms)`
2. Drop the first 7 characters: `partial = auth[7:]`
3. `signature = md5(timestamp_ms + body + partial)`
4. Send `body` with `x-mxc-nonce: timestamp_ms` and `x-mxc-sign: signature`.

The `ts` field inside the body and the `x-mxc-nonce` header must be the same
value, otherwise the server rejects the request. `sign()` guarantees this.

## Tests

No third-party test runner is required:

```bash
python -m unittest discover -s tests -v
```

The suite includes fixed golden vectors for the signing algorithm.

## License

MIT — see [LICENSE](LICENSE).
