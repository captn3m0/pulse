# Split canonical testssl findings into small per-topic files
def part: if test("^(SSLv|TLS1|ALPN|NPN|QUIC|TLS_|early_data|sessionresumption|SSL_session)") then "protocols"
  elif test("^(FS|DH_|cipher|supportedciphers|pre_128|prioritize)") then "kex"
  elif test("^(cert|intermediate|certs_|certificate|OCSP|DNS_CAA|host_certificate|pwned)") then "cert"
  elif test("^(HTTP|HSTS|HPKP|cookie|banner|security_headers|X-|Content-|Referrer|Permissions|NEL|Report-To|insecure_redirect)") then "http"
  else "other" end;
[ .[] | select((.id | part) == $p) ]
