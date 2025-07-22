package main

import (
	c "criptograph"
	"log"
)

func logError(err error) {
	if err != nil {
		log.Println(err)
	}
}

func main() {
	log.Println("[*] RSA test")
	rsa := c.NewRSAKeys()
	err := rsa.GenerateKey()
	logError(err)
	encriptRSAData, err := rsa.Encript([]byte("Hello RSA"))
	logError(err)
	decoderRSA := c.NewDecodeData(encriptRSAData)
	log.Println(decoderRSA.DataToString())
	err = decoderRSA.Decode(rsa)
	logError(err)
	log.Println(decoderRSA.DataToString())

	log.Println("[*] AES test")
	aes := c.NewAESKey()
	err = aes.GenerateKey()
	logError(err)
	encriptAESData, err := aes.Encript([]byte("Hello AES"))
	logError(err)
	decoderAES := c.NewDecodeData(encriptAESData)
	log.Println(decoderAES.DataToString())
	err = decoderAES.Decode(aes)
	logError(err)
	log.Println(decoderAES.DataToString())
}
