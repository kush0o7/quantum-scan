import paramiko

client = paramiko.SSHClient()
key = paramiko.RSAKey.from_private_key_file("id_rsa")
