import jwt

token = jwt.encode({"sub": "42"}, private_key, algorithm="RS256")
