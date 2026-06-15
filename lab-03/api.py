from flask import Flask, request, jsonify
from cipher.rsa import RSACipher


app = Flask(__name__)

# Khởi tạo thuật toán RSA
rsa_cipher = RSACipher()



# 1. API sinh cặp khóa RSA
@app.route('/api/rsa/generate_keys', methods=['GET'])
def rsa_generate_keys():
    try:
        rsa_cipher.generate_keys()
        return jsonify({'message': 'Keys generated successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# 2. API mã hóa dữ liệu
@app.route('/api/rsa/encrypt', methods=['POST'])
def rsa_encrypt():
    try:
        data = request.json
        message = data.get('message', '')
        key_type = data.get('key_type', 'public')
        
        private_key, public_key = rsa_cipher.load_keys()
        if key_type == 'public':
            key = public_key
        elif key_type == 'private':
            key = private_key
        else:
            return jsonify({'error': 'Invalid key type'}), 400
            
        encrypted_message = rsa_cipher.encrypt(message, key)
        encrypted_hex = encrypted_message.hex()
        return jsonify({'encrypted_message': encrypted_hex}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# 3. API giải mã dữ liệu
@app.route('/api/rsa/decrypt', methods=['POST'])
def rsa_decrypt():
    try:
        data = request.json
        ciphertext_hex = data.get('ciphertext', '')
        key_type = data.get('key_type', 'private')
        
        private_key, public_key = rsa_cipher.load_keys()
        if key_type == 'public':
            key = public_key
        elif key_type == 'private':
            key = private_key
        else:
            return jsonify({'error': 'Invalid key type'}), 400
            
        ciphertext = bytes.fromhex(ciphertext_hex)
        decrypted_message = rsa_cipher.decrypt(ciphertext, key)
        return jsonify({'decrypted_message': decrypted_message}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# 4. API ký số
@app.route('/api/rsa/sign', methods=['POST'])
def rsa_sign_message():
    try:
        data = request.json
        message = data.get('message', '')
        
        private_key, _ = rsa_cipher.load_keys()
        signature = rsa_cipher.sign(message, private_key)
        signature_hex = signature.hex()
        return jsonify({'signature': signature_hex}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# 5. API xác thực chữ ký
@app.route('/api/rsa/verify', methods=['POST'])
def rsa_verify_signature():
    try:
        data = request.json
        message = data.get('message', '')
        signature_hex = data.get('signature', '')
        
        public_key, _ = rsa_cipher.load_keys()
        signature = bytes.fromhex(signature_hex)
        is_verified = rsa_cipher.verify(message, signature, public_key)
        return jsonify({'is_verified': is_verified}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)