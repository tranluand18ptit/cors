mitmproxy -s intercept_auth.py \
	--mode reverse:https://localhost:9002 \
	--listen-host 127.0.0.1 \
	--listen-port 9003 \
	--certs localhost=certs/localhost.pem \
	--ssl-insecure