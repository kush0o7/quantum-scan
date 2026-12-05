from Crypto.Cipher import AES


class RSA:
    @staticmethod
    def generate(bits):
        return bits


cipher = AES.new(b"0" * 32, AES.MODE_GCM)
key = RSA.generate(2048)
