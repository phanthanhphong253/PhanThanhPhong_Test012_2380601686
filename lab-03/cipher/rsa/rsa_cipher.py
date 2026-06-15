import rsa
import os

class RSACipher:
    def __init__(self):
        # Đường dẫn thư mục lưu keys: cipher/rsa/keys/
        self.key_dir = os.path.join(os.path.dirname(__file__), 'keys')
        if not os.path.exists(self.key_dir):
            os.makedirs(self.key_dir)

    def generate_keys(self):
        (pubkey, privkey) = rsa.newkeys(2048)
        
        # Lưu dưới dạng PEM vào thư mục keys
        with open(os.path.join(self.key_dir, 'publicKey.pem'), 'wb') as f:
            f.write(pubkey.save_pkcs1('PEM'))
        with open(os.path.join(self.key_dir, 'privateKey.pem'), 'wb') as f:
            f.write(privkey.save_pkcs1('PEM'))

    def load_keys(self):
        with open(os.path.join(self.key_dir, 'privateKey.pem'), 'rb') as f:
            privkey = rsa.PrivateKey.load_pkcs1(f.read())
        with open(os.path.join(self.key_dir, 'publicKey.pem'), 'rb') as f:
            pubkey = rsa.PublicKey.load_pkcs1(f.read())
        return privkey, pubkey

    def encrypt(self, message: str, key) -> bytes:
        if isinstance(key, rsa.PrivateKey):
            # Nếu truyền vào PrivateKey để mã hóa, ta lấy phần public tương ứng
            pubkey = rsa.PublicKey(key.n, key.e)
            return rsa.encrypt(message.encode('utf-8'), pubkey)
        return rsa.encrypt(message.encode('utf-8'), key)

    def decrypt(self, ciphertext: bytes, key) -> str:
        if isinstance(key, rsa.PublicKey):
            raise ValueError("Không thể giải mã bằng Public Key sử dụng chuẩn đệm PKCS#1 v1.5.")
        decrypted = rsa.decrypt(ciphertext, key)
        return decrypted.decode('utf-8')

    def sign(self, message: str, key) -> bytes:
        # Ký số dùng Private Key và thuật toán băm SHA-256
        return rsa.sign(message.encode('utf-8'), key, 'SHA-256')

    def verify(self, message: str, signature: bytes, key) -> bool:
        try:
            rsa.verify(message.encode('utf-8'), signature, key)
            return True
        except rsa.VerificationError:
            return False
