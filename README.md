# Nghiên cứu về Mã hóa SHA-256

Repository này chứa các tài liệu và mã nguồn ví dụ để học tập về thuật toán mã hóa SHA-256.

## Tổng quan tài liệu

- [`SHA256_Overview.md`](./SHA256_Overview.md): Tài liệu chi tiết về SHA-256, các nguyên lý hoạt động, đặc điểm và ứng dụng thực tế.

## Mã nguồn ví dụ

Repository bao gồm nhiều ví dụ mã nguồn để minh họa các khía cạnh khác nhau của SHA-256:

1. [`sha256_example.py`](./sha256_example.py): Ví dụ cơ bản về cách sử dụng SHA-256 với thư viện hashlib của Python.
   - Băm văn bản đơn giản
   - Băm nội dung file
   - Minh họa hiệu ứng tuyết lở (avalanche effect)
   - Sử dụng HMAC-SHA256

2. [`sha256_implementation.py`](./sha256_implementation.py): Triển khai thuật toán SHA-256 từ đầu (không sử dụng thư viện có sẵn).
   - Minh họa chi tiết các bước của thuật toán SHA-256
   - So sánh kết quả với thư viện hashlib để xác nhận tính chính xác
   - Mục đích học tập, hiểu rõ cách hoạt động của thuật toán

3. [`password_authentication.py`](./password_authentication.py): Ví dụ thực tế về việc sử dụng SHA-256 trong xác thực mật khẩu.
   - Sử dụng salt để tăng cường bảo mật
   - Mô phỏng cơ sở dữ liệu người dùng
   - Minh họa quy trình đăng ký và xác thực người dùng
   - Phòng chống tấn công timing bằng cách so sánh constant-time

4. [`sha256_applications_demo.py`](./sha256_applications_demo.py): Demo toàn diện về các ứng dụng thực tế của SHA-256:
   - Lưu trữ mật khẩu với salt
   - Chữ ký số cho tài liệu
   - Mô phỏng xác thực SSL/TLS
   - Kiểm tra tính toàn vẹn file

5. [`SHA256_Practical_Examples.md`](./SHA256_Practical_Examples.md): Tài liệu chi tiết với các ví dụ thực tế về:
   - Hệ thống đăng nhập website
   - Ký tài liệu PDF
   - Kết nối HTTPS an toàn
   - Xác minh phần mềm tải xuống
   - Mã nguồn Python minh họa cho từng trường hợp

## Cách sử dụng

Để chạy các ví dụ, bạn cần có Python (phiên bản 3.6 trở lên) được cài đặt trên máy tính của mình.

1. Chạy ví dụ cơ bản:
```
python sha256_example.py
```

2. Chạy triển khai SHA-256 từ đầu:
```
python sha256_implementation.py
```

3. Chạy ví dụ xác thực mật khẩu:
```
python password_authentication.py
```

4. Chạy demo các ứng dụng thực tế:
```
python sha256_applications_demo.py
```

5. Mở trang web demo (JavaScript):
```
# Mở file index.html trong trình duyệt web
```

## Tài liệu tham khảo

1. [FIPS PUB 180-4: Secure Hash Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)
2. [RFC 6234: US Secure Hash Algorithms](https://tools.ietf.org/html/rfc6234)

## Lưu ý

Mã nguồn trong repository này chỉ dành cho mục đích học tập và nghiên cứu. Trong các ứng dụng thực tế cần bảo mật cao, nên sử dụng các thư viện mật mã đã được kiểm chứng như:

- Python: `hashlib`, `cryptography`
- JavaScript: `crypto-js`, `noble-hashes`
- Java: `java.security.MessageDigest`
- C#: `System.Security.Cryptography`

## Ứng dụng của SHA-256 trong thực tế

SHA-256 được sử dụng rộng rãi trong nhiều lĩnh vực:

1. **Blockchain và Cryptocurrency**: Bitcoin và nhiều cryptocurrency khác sử dụng SHA-256 trong quá trình đào coin (mining) và xác thực giao dịch.

2. **Chứng chỉ TLS/SSL**: Bảo đảm kết nối HTTPS an toàn.

3. **Xác thực tập tin**: Kiểm tra tính toàn vẹn của tập tin được tải xuống.

4. **Lưu trữ mật khẩu**: Kết hợp với salt để lưu trữ mật khẩu an toàn.

5. **Chữ ký số**: Xác thực tài liệu và phần mềm.
