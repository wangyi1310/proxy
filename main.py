#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import socket
import threading
import ssl
import re
import json
import time
import os
from urllib.parse import urlparse, parse_qs
from datetime import datetime
import logging
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from datetime import datetime, timedelta

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('mitm_proxy.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class MITMProxy:
    def __init__(self, host='127.0.0.1', port=8080):
        self.host = host
        self.port = port
        self.socket = None
        self.request_log = []
        self.ca_cert = None
        self.ca_key = None
        self.cert_cache = {}

        # 生成CA证书
        self.generate_ca_certificate()

    def generate_ca_certificate(self):
        if os.path.exists("ca_cert.pem") and os.path.exists("ca_key.pem"):
            try:
                # 加载现有CA证书
                with open("ca_cert.pem", "rb") as f:
                    self.ca_cert = x509.load_pem_x509_certificate(f.read())

                # 加载现有私钥
                with open("ca_key.pem", "rb") as f:
                    self.ca_key = serialization.load_pem_private_key(
                        f.read(),
                        password=None  # 私钥未加密
                    )

                logger.info("已加载现有CA证书: ca_cert.pem, ca_key.pem")
                return  # 加载成功，直接返回
            except Exception as e:
                logger.error(f"加载现有CA证书失败: {e}，将重新生成")

        """生成CA证书"""
        try:
            # 生成私钥
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )

            # 创建证书
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
                x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MITM Proxy"),
                x509.NameAttribute(NameOID.COMMON_NAME, "MITM Proxy CA"),
            ])

            cert = x509.CertificateBuilder().subject_name(
                subject
            ).issuer_name(
                issuer
            ).public_key(
                private_key.public_key()
            ).serial_number(
                x509.random_serial_number()
            ).not_valid_before(
                datetime.utcnow()
            ).not_valid_after(
                datetime.utcnow() + timedelta(days=365)
            ).add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            ).sign(private_key, hashes.SHA256())

            # 保存证书和私钥
            self.ca_cert = cert
            self.ca_key = private_key

            # 保存到文件
            with open("ca_cert.pem", "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))

            with open("ca_key.pem", "wb") as f:
                f.write(private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                ))

            logger.info("CA证书已生成: ca_cert.pem, ca_key.pem")
            logger.info("请将 ca_cert.pem 安装到浏览器的受信任根证书颁发机构")

        except Exception as e:
            logger.error(f"生成CA证书失败: {e}")
            logger.info("请安装 cryptography 库: pip install cryptography")

    def generate_certificate_for_domain(self, domain):
        """为指定域名生成证书"""
        if domain in self.cert_cache:
            return self.cert_cache[domain]

        try:
            # 生成私钥
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )

            # 创建证书
            subject = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
                x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MITM Proxy"),
                x509.NameAttribute(NameOID.COMMON_NAME, domain),
            ])

            # 添加SAN扩展
            san_list = [x509.DNSName(domain)]
            if domain.startswith('www.'):
                san_list.append(x509.DNSName(domain[4:]))
            else:
                san_list.append(x509.DNSName(f'www.{domain}'))

            cert = x509.CertificateBuilder().subject_name(
                subject
            ).issuer_name(
                self.ca_cert.subject
            ).public_key(
                private_key.public_key()
            ).serial_number(
                x509.random_serial_number()
            ).not_valid_before(
                datetime.utcnow()
            ).not_valid_after(
                datetime.utcnow() + timedelta(days=365)
            ).add_extension(
                x509.SubjectAlternativeName(san_list),
                critical=False,
            ).sign(self.ca_key, hashes.SHA256())

            # 缓存证书
            self.cert_cache[domain] = (cert, private_key)

            logger.info(f"为域名 {domain} 生成证书")
            return cert, private_key

        except Exception as e:
            logger.error(f"为域名 {domain} 生成证书失败: {e}")
            return None, None

    def start(self):
        """启动代理服务器"""
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            self.socket.bind((self.host, self.port))
            self.socket.listen(100)
            logger.info(f"MITM代理服务器启动在 {self.host}:{self.port}")
            logger.info("支持HTTPS内容解密和监控")

            while True:
                client_socket, addr = self.socket.accept()
                logger.info(f"新连接来自: {addr}")

                # 为每个连接创建新线程
                thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_socket, addr)
                )
                thread.daemon = True
                thread.start()

        except KeyboardInterrupt:
            logger.info("正在关闭代理服务器...")
            self.save_logs()
        finally:
            if self.socket:
                self.socket.close()

    def handle_client(self, client_socket, addr):
        """处理客户端连接"""
        try:
            # 接收客户端请求
            request = client_socket.recv(4096).decode('utf-8', errors='ignore')
            if not request:
                return

            # 解析请求
            first_line = request.split('\n')[0]
            method, url, version = first_line.split()

            if method == 'CONNECT':
                # HTTPS连接 - 使用MITM模式
                hostname, port = url.split(':')
                port = int(port)
                self.handle_https_mitm(client_socket, hostname, port, addr)
            else:
                # HTTP请求
                self.handle_http(client_socket, request, addr)

        except Exception as e:
            logger.error(f"处理客户端 {addr} 时出错: {e}")
        finally:
            client_socket.close()

    def handle_https_mitm(self, client_socket, hostname, port, addr):
        """处理HTTPS MITM连接"""
        try:
            # 生成目标域名的证书
            cert, key = self.generate_certificate_for_domain(hostname)
            if not cert or not key:
                logger.error(f"无法为 {hostname} 生成证书")
                return

            cert_file = f"temp_{hostname.replace('.', '_')}_cert.pem"
            key_file = f"temp_{hostname.replace('.', '_')}_key.pem"

            # 创建SSL上下文
            context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            with open(cert_file, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))

                # 保存私钥到临时文件
            with open(key_file, "wb") as f:
                f.write(key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                ))

            # context.load_cert_chain(certfile=None, keyfile=None,
            #                         cert=cert.public_bytes(serialization.Encoding.PEM),
            #                         key=key.private_bytes(encoding=serialization.Encoding.PEM,
            #                                               format=serialization.PrivateFormat.PKCS8,
            #                                               encryption_algorithm=serialization.NoEncryption()))
            context.load_cert_chain(certfile=cert_file, keyfile=key_file)

            # 发送连接建立响应
            client_socket.send(b"HTTP/1.1 200 Connection established\r\n\r\n")

            # 包装客户端连接为SSL
            ssl_client = context.wrap_socket(client_socket, server_side=True)

            logger.info(f"HTTPS MITM连接建立: {hostname}:{port}")

            # 连接到真实服务器
            real_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            real_server.connect((hostname, port))

            # 包装真实服务器连接为SSL
            real_context = ssl.create_default_context()
            real_ssl = real_context.wrap_socket(real_server, server_hostname=hostname)

            # 双向转发并解密数据
            self.forward_ssl_data(ssl_client, real_ssl, hostname)

        except Exception as e:
            logger.error(f"处理HTTPS MITM连接时出错: {e}")
        finally:
            if 'real_server' in locals():
                real_server.close()

    def forward_ssl_data(self, ssl_client, real_ssl, hostname):
        """转发SSL数据并记录解密内容"""

        def forward_to_real():
            try:
                while True:
                    data = ssl_client.recv(4096)
                    if not data:
                        break

                    # 记录解密的数据
                    try:
                        decoded = data.decode('utf-8', errors='ignore')
                        if decoded.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ')):
                            logger.info(f"解密请求 ({hostname}): {decoded[:200]}...")
                    except:
                        pass

                    real_ssl.send(data)
            except:
                pass

        def forward_to_client():
            try:
                while True:
                    data = real_ssl.recv(4096)
                    if not data:
                        break

                    # 记录解密的响应
                    try:
                        decoded = data.decode('utf-8', errors='ignore')
                        if decoded.startswith('HTTP/'):
                            logger.info(f"解密响应 ({hostname}): {decoded[:200]}...")
                    except:
                        pass

                    ssl_client.send(data)
            except:
                pass

        # 启动双向转发线程
        thread1 = threading.Thread(target=forward_to_real)
        thread2 = threading.Thread(target=forward_to_client)

        thread1.daemon = True
        thread2.daemon = True

        thread1.start()
        thread2.start()

        # 等待任一线程结束
        thread1.join()
        thread2.join()

    def handle_http(self, client_socket, request, addr):
        """处理HTTP请求"""
        try:
            # 解析请求
            first_line = request.split('\n')[0]
            method, url, version = first_line.split()

            parsed_url = urlparse(url)
            hostname = parsed_url.hostname
            port = parsed_url.port or 80
            path = parsed_url.path or '/'

            # 连接到目标服务器
            target_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            target_socket.connect((hostname, port))

            # 修改请求
            modified_request = self.modify_request(request, hostname, port)

            # 发送请求
            target_socket.send(modified_request.encode('utf-8'))

            # 转发响应
            while True:
                data = target_socket.recv(4096)
                if not data:
                    break
                client_socket.send(data)

            logger.info(f"HTTP请求完成: {method} {url}")

        except Exception as e:
            logger.error(f"处理HTTP请求时出错: {e}")
        finally:
            if 'target_socket' in locals():
                target_socket.close()

    def modify_request(self, request, hostname, port):
        """修改HTTP请求"""
        lines = request.split('\n')

        # 修改第一行
        first_line = lines[0].split()
        if len(first_line) >= 3:
            method = first_line[0]
            version = first_line[2]
            lines[0] = f"{method} / {version}"

        # 添加Host头
        modified_lines = []
        host_added = False

        for line in lines:
            if line.lower().startswith('host:'):
                modified_lines.append(f"Host: {hostname}:{port}")
                host_added = True
            else:
                modified_lines.append(line)

        if not host_added:
            modified_lines.insert(1, f"Host: {hostname}:{port}")

        return '\n'.join(modified_lines)

    def save_logs(self):
        """保存日志"""
        try:
            with open('mitm_requests.json', 'w', encoding='utf-8') as f:
                json.dump(self.request_log, f, indent=2, ensure_ascii=False)
            logger.info(f"已保存 {len(self.request_log)} 条请求记录")
        except Exception as e:
            logger.error(f"保存日志失败: {e}")


def main():
    """主函数"""
    print("MITM HTTPS代理服务器")
    print("=" * 60)
    print("功能:")
    print("- 支持HTTPS内容解密")
    print("- 需要安装CA证书到浏览器")
    print("- 可以查看HTTPS请求和响应内容")
    print("=" * 60)

    # 检查依赖
    try:
        from cryptography import x509
    except ImportError:
        print("请安装 cryptography 库:")
        print("pip install cryptography")
        return

    # 创建并启动代理服务器
    proxy = MITMProxy('127.0.0.1', 8080)

    try:
        proxy.start()
    except KeyboardInterrupt:
        print("\n代理服务器已停止")


if __name__ == "__main__":
    main()
