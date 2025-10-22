package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

//TIP <p>To run your code, right-click the code and select <b>Run</b>.</p> <p>Alternatively, click
// the <icon src="AllIcons.Actions.Execute"/> icon in the gutter and select the <b>Run</b> menu item from here.</p>

type DomainCert struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

type ProxyServer struct {
	CaCert    *x509.Certificate
	CaKey     *ecdsa.PrivateKey
	Host      string
	Port      int
	Socket    net.Conn
	CertCache map[string]*DomainCert
}

func InitProxyServer(hostname string, port int) *ProxyServer {
	p := &ProxyServer{
		Host:      "localhost",
		Port:      8080,
		CertCache: make(map[string]*DomainCert),
	}

	if hostname != "" {
		p.Host = hostname
	}

	if port > 0 {
		p.Port = port
	}

	err := p.GenerateCaCert()
	if err != nil {
		return nil
	}

	cert, key, err := p.LoadCACert()
	if err != nil {
		return nil
	}
	p.CaCert = cert
	p.CaKey = key

	return p
}

// 生成CA证书和私钥
func (p *ProxyServer) GenerateCaCert() error {
	// 检查CA证书是否已存在
	if _, err := os.Stat("ca_cert.pem"); os.IsNotExist(err) {
		// 生成EC私钥
		caPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return fmt.Errorf("无法生成CA私钥: %v", err)
		}

		// 设置CA证书模板
		caTemplate := x509.Certificate{
			SerialNumber: big.NewInt(2024),
			Subject: pkix.Name{
				Organization: []string{"MyProxy CA"},
				CommonName:   "MyProxy Root CA",
			},
			NotBefore:             time.Now(),
			NotAfter:              time.Now().AddDate(10, 0, 0), // 10年有效期
			IsCA:                  true,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			MaxPathLen:            0,
		}

		// 创建CA证书
		caBytes, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, &caPrivateKey.PublicKey, caPrivateKey)
		if err != nil {
			return fmt.Errorf("无法创建CA证书: %v", err)
		}

		// 保存CA证书到文件
		caCertOut, err := os.Create("ca_cert.pem")
		if err != nil {
			return fmt.Errorf("无法创建CA证书文件: %v", err)
		}
		defer caCertOut.Close()
		if err := pem.Encode(caCertOut, &pem.Block{Type: "CERTIFICATE", Bytes: caBytes}); err != nil {
			return fmt.Errorf("无法编码CA证书: %v", err)
		}

		// 保存CA私钥到文件
		caKeyOut, err := os.OpenFile("ca_key.pem", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			return fmt.Errorf("无法创建CA私钥文件: %v", err)
		}
		defer caKeyOut.Close()
		caKeyBytes, err := x509.MarshalECPrivateKey(caPrivateKey)
		if err != nil {
			return fmt.Errorf("无法编码CA私钥: %v", err)
		}
		if err := pem.Encode(caKeyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyBytes}); err != nil {
			return fmt.Errorf("无法写入CA私钥: %v", err)
		}

		fmt.Println("CA证书和私钥已生成")
	} else {
		// CA证书已存在，不需要重新生成
		fmt.Println("CA证书已存在")
	}
	return nil
}

// 加载CA证书和私钥
func (p *ProxyServer) LoadCACert() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	// 读取CA证书
	caCertData, err := os.ReadFile("ca_cert.pem")
	if err != nil {
		return nil, nil, fmt.Errorf("无法读取CA证书: %v", err)
	}

	caCertBlock, _ := pem.Decode(caCertData)
	if caCertBlock == nil {
		return nil, nil, fmt.Errorf("无法解码CA证书")
	}

	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("无法解析CA证书: %v", err)
	}

	// 读取CA私钥
	caKeyData, err := os.ReadFile("ca_key.pem")
	if err != nil {
		return nil, nil, fmt.Errorf("无法读取CA私钥: %v", err)
	}

	caKeyBlock, _ := pem.Decode(caKeyData)
	if caKeyBlock == nil {
		return nil, nil, fmt.Errorf("无法解码CA私钥")
	}

	caKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("无法解析CA私钥: %v", err)
	}

	return caCert, caKey, nil
}

func (p *ProxyServer) GenerateDomainCert(domain string) (*DomainCert, error) {
	// 加载CA证书和私钥
	if v, ok := p.CertCache[domain]; ok {
		return v, nil
	}

	caCert, caKey, err := p.LoadCACert()
	if err != nil {
		return nil, err
	}

	// 生成域名私钥
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("无法生成域名私钥: %v", err)
	}

	// 设置域名证书模板
	certTemplate := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Organization: []string{"MyProxy"},
			CommonName:   domain,
		},
		Issuer:      caCert.Subject,
		NotBefore:   time.Now(),
		NotAfter:    time.Now().AddDate(1, 0, 0), // 1年有效期
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		DNSNames:    []string{domain},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}

	// 使用CA签发域名证书
	certBytes, err := x509.CreateCertificate(rand.Reader, &certTemplate, caCert, &privateKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("无法创建域名证书: %v", err)
	}

	certificate, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, err
	}
	p.CertCache[domain] = &DomainCert{
		Cert: certificate,
		Key:  privateKey,
	}
	fmt.Printf("已为域名 %s 生成证书和私钥\n", domain)
	return p.CertCache[domain], nil
}

func (p *ProxyServer) CreatTcpServer() (net.Listener, error) {
	// 创建TCP地址字符串
	addr := fmt.Sprintf("%s:%d", p.Host, p.Port)

	// 使用Go标准库的net.Listen创建TCP监听器，这是更推荐的方式
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("创建TCP监听器失败: %v", err)
	}

	// 输出服务器启动信息
	fmt.Printf("TCP服务器已启动，监听地址: %s\n", addr)
	return listener, nil
}

func (p *ProxyServer) StartServer() error {
	// 创建监听器
	listener, err := p.CreatTcpServer()
	if err != nil {
		return err
	}
	defer listener.Close()

	// 主循环：不断接受新连接
	for {
		// 调用Accept()方法等待并接受新的连接
		conn, err := listener.Accept()
		if err != nil {
			// 检查错误类型，如果是监听器已关闭则退出循环
			select {
			case <-time.After(time.Millisecond):
				// 非致命错误，记录并继续
				fmt.Printf("接受连接错误: %v\n", err)
				continue
			default:
				// 可能是监听器已关闭，退出循环
				fmt.Println("监听器已关闭")
				return nil
			}
		}

		// 为每个连接创建一个goroutine进行处理，避免阻塞主循环
		go p.handleConnection(conn)
	}
}

func (p *ProxyServer) CreateTcpClient(serverAddr string) (net.Conn, error) {
	conn, err := net.Dial("tcp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("无法连接到服务器: %v", err)
	}
	fmt.Printf("已连接到服务器: %s\n", serverAddr)
	return conn, nil
}

func (p *ProxyServer) ModifyRequest(request string) {

}

func (d *DomainCert) ToTLSCertificate() (*tls.Certificate, error) {
	certBytes := d.Cert.Raw

	// 将私钥编码为 DER 格式
	keyBytes, err := x509.MarshalECPrivateKey(d.Key)
	if err != nil {
		return nil, fmt.Errorf("无法编码私钥: %v", err)
	}

	// 创建 PEM 块
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	// 创建tls.Certificate
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("创建X509密钥对失败: %v", err)
	}

	return &cert, nil
}

func (p *ProxyServer) HandleHttpsRequest(clientConn net.Conn, hostname string, port string) {
	domainCert, err := p.GenerateDomainCert(hostname)
	if err != nil {
		return
	}
	clientConn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	cert, err := domainCert.ToTLSCertificate()
	if err != nil {
		return
	}

	tlsConfig := tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}

	//
	clientTlsConn := tls.Server(clientConn, &tlsConfig)
	err = clientTlsConn.Handshake()
	if err != nil {
		return
	}
	defer clientTlsConn.Close()

	realConn, err := p.CreateTcpClient(fmt.Sprintf("%s:%s", hostname, port))
	if err != nil {
		return
	}

	realTlsConfig := tls.Config{
		InsecureSkipVerify: true,
	}

	//连接server
	realServerTlsConn := tls.Client(realConn, &realTlsConfig)
	err = realServerTlsConn.Handshake()
	if err != nil {
		return
	}
	defer realServerTlsConn.Close()
	//创建一个等待组，用于等待两个goroutine完成
	wg := sync.WaitGroup{}
	wg.Add(2)

	go func() {
		defer wg.Done()
		n := 0
		for {
			//读取client的数据
			buffer := make([]byte, 4096)
			clientTlsConn.SetDeadline(time.Now().Add(30 * time.Second))
			n, err = clientTlsConn.Read(buffer)
			if err != nil || n <= 0 {
				return
			}

			realServerTlsConn.SetDeadline(time.Now().Add(30 * time.Second))
			n, err = realServerTlsConn.Write(buffer[:n])
			if err != nil || n <= 0 {
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		n := 0
		for {
			//读取服务端数据
			buffer := make([]byte, 4096)
			var err error
			realServerTlsConn.SetDeadline(time.Now().Add(30 * time.Second))
			n, err = realServerTlsConn.Read(buffer)
			if err != nil || n <= 0 {
				return
			}

			//返回给服务端
			clientTlsConn.SetDeadline(time.Now().Add(30 * time.Second))
			n, err = clientTlsConn.Write(buffer[:n])
			if err != nil || n <= 0 {
				return
			}
		}
	}()

	wg.Wait()
}

func (p *ProxyServer) HandleHttpRequest(clientConn net.Conn, req string) {
	firstLine := strings.Split(req, "\n")[0]
	parts := strings.Split(firstLine, " ")
	if len(parts) < 3 {
		fmt.Printf("无效的请求行: %s\n", firstLine)
		return
	}
	_, rawUrl := parts[0], parts[1]
	parse, err := url.Parse(rawUrl)
	if err != nil {
		return
	}
	host := parse.Hostname()
	port := parse.Port()
	if port == "" {
		port = "80"
	}
	path := parse.Path
	if path == "" {
		path = "/"
	}

	serverAddr := fmt.Sprintf("%s:%s", host, port)
	realServerConn, err := p.CreateTcpClient(serverAddr)
	if err != nil {
		return
	}
	defer realServerConn.Close()

	_, err = realServerConn.Write([]byte(req))
	if err != nil {
		return
	}

	wg := sync.WaitGroup{}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			n := 0
			buffer := make([]byte, 4096)
			n, err = clientConn.Read(buffer)
			if err != nil || n <= 0 {
				return
			}
			//返回给客户端
			var err error
			n, err = realServerConn.Write(buffer[:n])
			if err != nil || n <= 0 {
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			//读取服务端数据
			buffer := make([]byte, 4096)
			var err error
			n := 0
			n, err = realServerConn.Read(buffer)
			if err != nil || n <= 0 {
				return
			}

			//返回给服务端
			n, err = clientConn.Write(buffer[:n])
			if err != nil || n <= 0 {
				return
			}
		}
	}()

	wg.Wait()
}

// 处理单个连接的方法
func (p *ProxyServer) handleConnection(conn net.Conn) {
	// 确保在函数退出时关闭连接
	defer func() {
		conn.Close()
		fmt.Printf("连接已关闭: %s\n", conn.RemoteAddr().String())
	}()

	fmt.Printf("新连接已建立: %s\n", conn.RemoteAddr().String())

	// 缓冲区，用于读取数据
	buffer := make([]byte, 4096)

	// 循环读取数据
	n, err := conn.Read(buffer)
	if n <= 4 && err != nil {
		// 连接关闭或读取错误
		if !errors.Is(err, net.ErrClosed) {
			fmt.Printf("读取数据错误: %v\n", err)
		}
		return
	}

	req := string(buffer[:n])
	fmt.Printf("接收到数据 from %s: %s\n", conn.RemoteAddr().String(), req)
	firstLine := strings.Split(req, "\n")[0]
	parts := strings.Split(firstLine, " ")
	if len(parts) < 3 {
		fmt.Printf("无效的请求行: %s\n", firstLine)
		return
	}
	method, url := parts[0], parts[1]
	if method == http.MethodConnect {
		hostPort := strings.Split(url, ":")
		if len(hostPort) != 2 {
			fmt.Printf("无效的CONNECT请求: %s\n", url)
			return
		}
		host, port := hostPort[0], hostPort[1]
		fmt.Printf("CONNECT请求目标: %s:%s\n", host, port)
		p.HandleHttpsRequest(conn, host, port)
	} else {
		p.HandleHttpRequest(conn, req)
	}

}

func main() {
	// 初始化代理服务器
	proxy := InitProxyServer("localhost", 8081)

	// 启动服务器
	if err := proxy.StartServer(); err != nil {
		fmt.Printf("启动服务器失败: %v\n", err)
		return
	}
}
