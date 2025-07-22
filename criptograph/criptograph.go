package criptograph

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"os"
)

// general interface
type CoderUtils interface {
	GenerateKey() error
	SaveKey() error
	LoadKey(filename string) error
	Encript(data []byte) ([]byte, error)
	GetDecodeDerKey() string
}

type RSAKeys struct {
	PrivateKey    *rsa.PrivateKey
	PublicKey     *rsa.PublicKey
	DerPrivateKey string
	DerPublicKey  string
}

type AESKey struct {
	Key    []byte
	DerKey string
}

type Decoder interface {
	Decode(alg CoderUtils) error
	GetData() []byte
	DataToString() string
}

type DecodeData struct {
	Data []byte
}

func NewDecodeData(data []byte) *DecodeData {
	return &DecodeData{
		Data: data,
	}
}

func NewRSAKeys() *RSAKeys {
	return &RSAKeys{}
}

func (k *RSAKeys) GenerateKey() error {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Printf("[!] err generate private key, %v", err)
		return err
	}
	publicKey := &privateKey.PublicKey
	k.PrivateKey = privateKey
	k.PublicKey = publicKey
	bytePrivateKey := x509.MarshalPKCS1PrivateKey(k.PrivateKey)
	k.DerPrivateKey = base64.StdEncoding.EncodeToString(bytePrivateKey)
	bytePublicKey := x509.MarshalPKCS1PublicKey(k.PublicKey)
	k.DerPublicKey = base64.StdEncoding.EncodeToString(bytePublicKey)
	return nil
}

func (k *RSAKeys) GenerateNewPublicKey() error {
	if k.PrivateKey != nil {
		k.PublicKey = &k.PrivateKey.PublicKey
		return nil
	}
	return fmt.Errorf("Private key not defined")
}

func (k *RSAKeys) SaveKey() error {
	if k.PrivateKey == nil {
		return fmt.Errorf("private key not defined")
	}
	if k.PublicKey == nil {
		return fmt.Errorf("public key not defined")
	}
	bytePrivateKey := x509.MarshalPKCS1PrivateKey(k.PrivateKey)
	k.DerPrivateKey = base64.StdEncoding.EncodeToString(bytePrivateKey)
	bytePublicKey := x509.MarshalPKCS1PublicKey(k.PublicKey)
	k.DerPublicKey = base64.StdEncoding.EncodeToString(bytePublicKey)
	err := os.WriteFile("private.key", []byte(k.DerPrivateKey), 0644)
	err = os.WriteFile("public.key", []byte(k.DerPublicKey), 0644)
	if err != nil {
		return fmt.Errorf("err to save key in files, %v", err)
	}
	return nil
}

func (k *RSAKeys) LoadKey(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("err read file: [%s], %v", filename, err)
	}
	base64Key := string(data)
	derByte, err := base64.StdEncoding.DecodeString(base64Key)
	if err != nil {
		return fmt.Errorf("err decode base64Key, %v", err)
	}
	k.PrivateKey, err = x509.ParsePKCS1PrivateKey(derByte)
	if err == nil {
		k.DerPrivateKey = base64Key
		return nil
	}
	k.PublicKey, err = x509.ParsePKCS1PublicKey(derByte)
	if err == nil {
		k.DerPublicKey = base64Key
		return nil
	}
	return fmt.Errorf("undefined key format")

}

func (k *RSAKeys) Encript(data []byte) ([]byte, error) {
	if len(data) > (k.PublicKey.Size() - 11) { // 11 byte is pudding
		return nil, fmt.Errorf("size of data is so big, maxSize={%d}, your data={%d}", k.PublicKey.Size(), len(data))
	}
	cipherData, err := rsa.EncryptPKCS1v15(rand.Reader, k.PublicKey, data)
	if err != nil {
		return nil, err
	}
	return cipherData, nil
}

func (k *RSAKeys) GetDecodeDerKey() string {
	return k.DerPrivateKey
}

func NewAESKey() *AESKey {
	return &AESKey{}
}

func (k *AESKey) GenerateKey() error {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return err
	}
	k.Key = key
	k.DerKey = base64.StdEncoding.EncodeToString(k.Key)
	return nil
}

func (k *AESKey) Encript(data []byte) ([]byte, error) {
	//gcm
	if k.Key == nil {
		return nil, fmt.Errorf("key is not defined")
	}
	block, err := aes.NewCipher(k.Key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	cipherData := gcm.Seal(nonce, nonce, data, nil)
	return cipherData, nil
}

func (k *AESKey) SaveKey() error {
	if len(k.Key) == 0 {
		return fmt.Errorf("key is not defined")
	}
	k.DerKey = base64.StdEncoding.EncodeToString(k.Key)
	err := os.WriteFile("aes-private.key", []byte(k.DerKey), 0644)
	if err != nil {
		return fmt.Errorf("err to save key in files, %v", err)
	}
	return nil
}

func (k *AESKey) LoadKey(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("err read file: [%s], %v", filename, err)
	}
	base64Key := string(data)
	k.Key, err = base64.StdEncoding.DecodeString(base64Key)
	if err != nil {
		return fmt.Errorf("err decode base64Key, %v", err)
	}
	k.DerKey = base64Key
	return nil
}

func (k *AESKey) GetDecodeDerKey() string {
	return k.DerKey
}

func (d *DecodeData) GetData() []byte {
	return d.Data
}

func (d *DecodeData) Decode(alg CoderUtils) error {
	key := alg.GetDecodeDerKey()
	if key == "" {
		return fmt.Errorf("key is not defined")
	}
	derByte, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return fmt.Errorf("err decode base64Key, %v", err)
	}
	switch isKey := alg.(type) {
	case *RSAKeys:
		privateKey, err := x509.ParsePKCS1PrivateKey(derByte)
		if err != nil {
			return fmt.Errorf("failed to parse RSA private key: %v", err)
		}
		plainData, err := rsa.DecryptPKCS1v15(nil, privateKey, d.Data)
		if err != nil {
			return fmt.Errorf("RSA decryption failed: %v", err)
		}
		d.Data = plainData
		return nil
	case *AESKey:
		block, err := aes.NewCipher(derByte)
		if err != nil {
			return fmt.Errorf("failed to create AES cipher: %v", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return fmt.Errorf("failed to create GCM: %v", err)
		}
		if len(d.Data) < gcm.NonceSize() {
			return fmt.Errorf("cipher data is too short")
		}
		nonseSize := gcm.NonceSize()
		nonse, cipherData := d.Data[:nonseSize], d.Data[nonseSize:]
		plainData, err := gcm.Open(nil, nonse, cipherData, nil)
		if err != nil {
			return fmt.Errorf("AES decryption failed: %v", err)
		}
		d.Data = plainData
		return nil
	default:
		return fmt.Errorf("underfined type key, type:{%T}, is not type RSA or AES", isKey)
	}
}

func (d *DecodeData) DataToString() string {
	return string(d.Data)
}
