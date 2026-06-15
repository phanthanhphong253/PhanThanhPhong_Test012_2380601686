import sys
import requests
import os
from PyQt5.QtWidgets import QApplication, QMainWindow, QMessageBox
from ui.rsa import Ui_MainWindow

# Thiết lập đường dẫn plugin Qt nếu cần thiết (đặc biệt trên môi trường Windows thực hành)
if os.path.exists("platforms"):
    os.environ['QT_QPA_PLATFORM_PLUGIN_PATH'] = "./platforms"

class MyApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)
        
        self.base_url = "http://127.0.0.1:5000/api/rsa"
        
        # Kết nối sự kiện cho các nút bấm trên giao diện
        self.ui.btn_gen_keys.clicked.connect(self.call_api_gen_keys)
        self.ui.btn_encrypt.clicked.connect(self.call_api_encrypt)
        self.ui.btn_decrypt.clicked.connect(self.call_api_decrypt)
        self.ui.btn_sign.clicked.connect(self.call_api_sign)
        self.ui.btn_verify.clicked.connect(self.call_api_verify)

    def call_api_gen_keys(self):
        url = f"{self.base_url}/generate_keys"
        try:
            response = requests.get(url)
            if response.status_code == 200:
                data = response.json()
                QMessageBox.information(self, "Thành công", data.get("message", "Khởi tạo cặp khóa thành công!"))
            else:
                QMessageBox.warning(self, "Lỗi", "Không thể khởi tạo cặp khóa.")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi kết nối", f"Không thể kết nối đến Server: {str(e)}")

    def call_api_encrypt(self):
        url = f"{self.base_url}/encrypt"
        plain_text = self.ui.txt_plain.toPlainText()
        
        if not plain_text:
            QMessageBox.warning(self, "Chú ý", "Vui lòng nhập văn bản cần mã hóa (Plain Text)!")
            return

        # Payload 
        payload = {
            "message": plain_text,
            "key_type": "public"
        }
        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                # Hiển thị bản mã hóa (hex) vào ô txt_cipher
                self.ui.txt_cipher.setPlainText(data.get("encrypted_message", ""))
                QMessageBox.information(self, "Thông báo", "Mã hóa dữ liệu hoàn tất.")
            else:
                QMessageBox.warning(self, "Lỗi", f"Yêu cầu mã hóa thất bại (Mã lỗi: {response.status_code}).")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", f"Quá trình mã hóa thất bại: {str(e)}")

    def call_api_decrypt(self):
        url = f"{self.base_url}/decrypt"
        cipher_text = self.ui.txt_cipher.toPlainText()
        
        if not cipher_text:
            QMessageBox.warning(self, "Chú ý", "Không tìm thấy bản mã (Cipher Text) để giải mã!")
            return

        # Payload 
        payload = {
            "ciphertext": cipher_text,
            "key_type": "private"
        }
        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                # Hiển thị bản giải mã vào ô txt_plain
                self.ui.txt_plain.setPlainText(data.get("decrypted_message", ""))
                QMessageBox.information(self, "Thông báo", "Giải mã dữ liệu hoàn tất.")
            else:
                QMessageBox.warning(self, "Lỗi", f"Yêu cầu giải mã thất bại (Mã lỗi: {response.status_code}).")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", f"Quá trình giải mã thất bại: {str(e)}")

    def call_api_sign(self):
        url = f"{self.base_url}/sign"
        message = self.ui.txt_information.toPlainText()
        
        if not message:
            QMessageBox.warning(self, "Chú ý", "Nhập nội dung cần ký (Information)!")
            return

        # Payload 
        payload = {"message": message}
        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                # Hiển thị chữ ký dạng hex vào ô txt_signature
                self.ui.txt_signature.setPlainText(data.get("signature", ""))
                QMessageBox.information(self, "Thông báo", "Đã tạo chữ ký số thành công.")
            else:
                QMessageBox.warning(self, "Lỗi", f"Yêu cầu ký số thất bại (Mã lỗi: {response.status_code}).")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", f"Không thể tạo chữ ký: {str(e)}")

    def call_api_verify(self):
        url = f"{self.base_url}/verify"
        message = self.ui.txt_information.toPlainText()
        signature = self.ui.txt_signature.toPlainText()
        
        if not message or not signature:
            QMessageBox.warning(self, "Chú ý", "Cần có cả thông điệp (Information) và chữ ký (Signature) để xác thực!")
            return

        # Payload 
        payload = {
            "message": message,
            "signature": signature
        }
        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                if data.get("is_verified"):
                    QMessageBox.information(self, "Kết quả", "Xác thực thành công: Chữ ký hợp lệ!")
                else:
                    QMessageBox.warning(self, "Kết quả", "Cảnh báo: Chữ ký không hợp lệ hoặc dữ liệu đã bị chỉnh sửa!")
            else:
                QMessageBox.warning(self, "Lỗi", f"Yêu cầu xác thực chữ ký thất bại (Mã lỗi: {response.status_code}).")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi", f"Lỗi trong quá trình xác thực: {str(e)}")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MyApp()
    window.show()
    sys.exit(app.exec_())