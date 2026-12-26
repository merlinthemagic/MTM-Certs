### What is this?

A way to create and work with certificates


#### Create a new self signed root CA
```
$keyObj		= \MTM\Encrypt\Factories::getRSA()->getTool()->createPrivateKey(4096);
$csrObj		= \MTM\Certs\Factories::getTools()->getCSR()->get($keyObj, "My Company Root CA", "My Company", "My Company Certificate Authority", "US", "FL", "Tampa", "certificates@mycompany.com");
$caObj			= \MTM\Certs\Factories::getTools()->getCRT()->getCA($csrObj, 7300);
```
#### Make a Intermediate Certificate, signed by the root cert
```
$keyObj		= \MTM\Encrypt\Factories::getRSA()->getTool()->createPrivateKey(4096);
$csrObj		= \MTM\Certs\Factories::getTools()->getCSR()->get($keyObj, "My Company Intermediate", "My Company", "My Company Certificate Authority", "US", "FL", "Tampa", "certificates@mycompany.com");
$iCaObj		= \MTM\Certs\Factories::getTools()->getCRT()->getIntermediateCA($csrObj, $caObj, 7300);
```
#### Make a Server Certificate, signed by the intermediate cert
```
$keyObj		= \MTM\Encrypt\Factories::getRSA()->getTool()->createPrivateKey(2048);
$csrObj		= \MTM\Certs\Factories::getTools()->getCSR()->get($keyObj, "server1.mycompany.com", "My Company", "My Company Certificate Authority", "US", "FL", "Tampa", "certificates@mycompany.com");
$sCrtObj	= \MTM\Certs\Factories::getTools()->getCRT()->getServerCRT($csrObj, $iCaObj, 7300, array("server111.mycompany.com"));
```
		
#### Make a Client Certificate, signed by the intermediate cert
```
$keyObj		= \MTM\Encrypt\Factories::getRSA()->getTool()->createPrivateKey(2048);
$csrObj		= \MTM\Certs\Factories::getTools()->getCSR()->get($keyObj, "client1.mycompany.com", "My Company", "My Company Certificate Authority", "US", "FL", "Tampa", "certificates@mycompany.com");
$cCrtObj		= \MTM\Certs\Factories::getTools()->getCRT()->getClientCRT($csrObj, $iCaObj, 7300, array("client11.mycompany.com"));
```

#### Use EC keys instead of RSA
Any step above accepts an EC key in place of the RSA key. The key usage extensions are picked from the key type.
RSA and EC can be mixed in one chain, e.g. an EC server certificate signed by an RSA CA.
```
$keyObj		= \MTM\Encrypt\Factories::getEC()->getTool()->createPrivateKey("prime256v1"); //or secp384r1, secp521r1
$csrObj		= \MTM\Certs\Factories::getTools()->getCSR()->get($keyObj, "server2.mycompany.com", "My Company", "My Company Certificate Authority", "US", "FL", "Tampa", "certificates@mycompany.com");
$sCrtObj	= \MTM\Certs\Factories::getTools()->getCRT()->getServerCRT($csrObj, $iCaObj, 365, array("server222.mycompany.com"));

//an existing PEM key works as well
$keyObj		= \MTM\Encrypt\Factories::getEC()->getPrivateKey($pemStr, $passPhrase);
```

#### Hash algorithms
The last argument of the CSR and CRT methods is the hash algorithm, default is sha256.
Allowed: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512. Anything older (md5, sha1, sha224) is rejected.
```
$csrObj		= \MTM\Certs\Factories::getTools()->getCSR()->get($keyObj, "server3.mycompany.com", "My Company", "My Company Certificate Authority", "US", "FL", "Tampa", "certificates@mycompany.com", "pem", "sha384");
$sCrtObj	= \MTM\Certs\Factories::getTools()->getCRT()->getServerCRT($csrObj, $iCaObj, 365, array(), "sha384");
```
SHA3 depends on the local OpenSSL: version 3.0 can sign but not verify ECDSA with SHA3, so that combination is refused there. Few TLS clients accept SHA3 signatures, sha256 / sha384 / sha512 are the safe choices.

#### Server and client in one certificate
```
$bCrtObj	= \MTM\Certs\Factories::getTools()->getCRT()->getServerAndClientCRT($csrObj, $iCaObj, 365, array("server111.mycompany.com"));
```

#### Key and signature details
```
$dObj		= $sCrtObj->getDetail();
echo $dObj->keyType; //rsa or ec
echo $dObj->keyBits; //e.g. 2048 or 256
echo $dObj->keyCurve; //e.g. prime256v1, null for RSA
echo $dObj->signatureAlgo; //e.g. RSA-SHA256 or ecdsa-with-SHA384
```
