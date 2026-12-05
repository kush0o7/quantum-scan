import jwt

token = jwt.encode({"sub": "42"}, secret, algorithm="HS256")
default = jwt.encode({"sub": "42"}, secret)
