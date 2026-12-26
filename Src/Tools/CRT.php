<?php
//� 2019 Martin Peter Madsen
namespace MTM\Certs\Tools;

class CRT
{
	public function getCA($csrObj, $validDays=7300, $hashAlgo="sha256")
	{
		$hashAlgo	= \MTM\Certs\Factories::getTools()->getOpenSsl()->getHashAlgo($hashAlgo);
		$lines		= \MTM\Certs\Factories::getTools()->getOpenSsl()->getCA();
		$tmpFile	= \MTM\FS\Factories::getFiles()->getTempFile("cnf");
		$tmpFile->setContent(implode("\n", $lines));
		
		try {
			$serial		= str_replace(".", "",  \MTM\Utilities\Factories::getTime()->getMicroEpoch());
			\MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors();//clear
			$rData		= openssl_csr_sign($csrObj->get(), null, array($csrObj->getPrivateKey()->get(), $csrObj->getPrivateKey()->getPassPhrase()), $validDays, array("config" => $tmpFile->getPathAsString(), "x509_extensions" => "v3_ca", "digest_alg" => $hashAlgo), $serial);
			if (
				$rData instanceof \OpenSSLCertificate === false
				&& is_resource($rData) === false
			) {
				throw new \Exception("Failed to sign certificate: " . \MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors(), 5555);
			}
			$valid	= @openssl_x509_export($rData, $certStr);
			if ($valid !== true) {
				throw new \Exception("Failed to export signed certificate", 5555);
			}
			$this->validateSignature($certStr, $certStr, $hashAlgo);
			
			$tmpFile->delete();
			return \MTM\Certs\Factories::getCerts()->getCA($certStr, $csrObj->getPrivateKey());
			
		} catch (\Exception $e) {
			$tmpFile->delete();
			throw $e;
		}
	}
	public function getIntermediateCA($csrObj, $caObj, $validDays=7300, $hashAlgo="sha256")
	{
		$hashAlgo	= \MTM\Certs\Factories::getTools()->getOpenSsl()->getHashAlgo($hashAlgo);
		$lines		= \MTM\Certs\Factories::getTools()->getOpenSsl()->getIntermediate();
		$tmpFile	= \MTM\FS\Factories::getFiles()->getTempFile("cnf");
		$tmpFile->setContent(implode("\n", $lines));
		
		try {
			$serial		= str_replace(".", "",  \MTM\Utilities\Factories::getTime()->getMicroEpoch());
			\MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors();//clear
			$rData		= openssl_csr_sign($csrObj->get(), $caObj->get(), array($caObj->getPrivateKey()->get(), $caObj->getPrivateKey()->getPassPhrase()), $validDays, array("config" => $tmpFile->getPathAsString(), "x509_extensions" => "v3_intermediate_ca", "digest_alg" => $hashAlgo), $serial);
			if (
				$rData instanceof \OpenSSLCertificate === false
				&& is_resource($rData) === false
			) {
				throw new \Exception("Failed to sign certificate: " . \MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors(), 5555);
			}
			$valid	= @openssl_x509_export($rData, $certStr);
			if ($valid !== true) {
				throw new \Exception("Failed to export signed certificate", 5555);
			}
			$this->validateSignature($certStr, $caObj->get(), $hashAlgo);
			
			$tmpFile->delete();
			return \MTM\Certs\Factories::getCerts()->getCA($certStr, $csrObj->getPrivateKey());
			
		} catch (\Exception $e) {
			$tmpFile->delete();
			throw $e;
		}
	}
	public function getServerCRT($csrObj, $caObj, $validDays=365, $altDns=array(), $hashAlgo="sha256")
	{
		$detail		= openssl_csr_get_subject($csrObj->get());
		//common name must be included in the alt DNS as the first item
		array_unshift($altDns, $detail["CN"]);
		$altDns		= array_unique($altDns);

		$sslObj		= \MTM\Certs\Factories::getTools()->getOpenSsl();
		$hashAlgo	= $sslObj->getHashAlgo($hashAlgo);
		//RSA or EC key, the key usage in the certificate depends on the type
		$keyType	= $sslObj->getKeyDetail(openssl_csr_get_public_key($csrObj->get()))->type;
		$lines		= $sslObj->getServer($altDns, $keyType);
		$tmpFile	= \MTM\FS\Factories::getFiles()->getTempFile("cnf");
		$tmpFile->setContent(implode("\n", $lines));

		try {
			$serial		= str_replace(".", "",  \MTM\Utilities\Factories::getTime()->getMicroEpoch(false));
			\MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors();//clear
			$rData		= openssl_csr_sign($csrObj->get(), $caObj->get(), array($caObj->getPrivateKey()->get(), $caObj->getPrivateKey()->getPassPhrase()), $validDays, array("config" => $tmpFile->getPathAsString(), "x509_extensions" => "server_cert", "digest_alg" => $hashAlgo), $serial);
			if (
				$rData instanceof \OpenSSLCertificate === false
				&& is_resource($rData) === false
			) {
				throw new \Exception("Failed to sign certificate: " . \MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors(), 5555);
			}
			$valid	= @openssl_x509_export($rData, $certStr);
			if ($valid !== true) {
				throw new \Exception("Failed to export signed certificate", 5555);
			}
			$this->validateSignature($certStr, $caObj->get(), $hashAlgo);
			
			$tmpFile->delete();
			return \MTM\Certs\Factories::getCerts()->getCRT($certStr, $csrObj->getPrivateKey());
			
		} catch (\Exception $e) {
			$tmpFile->delete();
			throw $e;
		}
	}
	public function getClientCRT($csrObj, $caObj, $validDays=365, $altDns=array(), $hashAlgo="sha256")
	{
		$detail		= openssl_csr_get_subject($csrObj->get());
		//common name must be included in the alt DNS as the first item
		array_unshift($altDns, $detail["CN"]);
		$altDns		= array_unique($altDns);
		
		$sslObj		= \MTM\Certs\Factories::getTools()->getOpenSsl();
		$hashAlgo	= $sslObj->getHashAlgo($hashAlgo);
		//RSA or EC key, the key usage in the certificate depends on the type
		$keyType	= $sslObj->getKeyDetail(openssl_csr_get_public_key($csrObj->get()))->type;
		$lines		= $sslObj->getClient($altDns, $keyType);
		$tmpFile	= \MTM\FS\Factories::getFiles()->getTempFile("cnf");
		$tmpFile->setContent(implode("\n", $lines));
		
		try {
			
			$serial		= str_replace(".", "",  \MTM\Utilities\Factories::getTime()->getMicroEpoch(false));
			\MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors();//clear
			$rData		= openssl_csr_sign($csrObj->get(), $caObj->get(), array($caObj->getPrivateKey()->get(), $caObj->getPrivateKey()->getPassPhrase()), $validDays, array("config" => $tmpFile->getPathAsString(), "x509_extensions" => "client_cert", "digest_alg" => $hashAlgo), $serial);
			if (
				$rData instanceof \OpenSSLCertificate === false
				&& is_resource($rData) === false
			) {
				throw new \Exception("Failed to sign certificate: " . \MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors(), 5555);
			}
			$valid	= @openssl_x509_export($rData, $certStr);
			if ($valid !== true) {
				throw new \Exception("Failed to export signed certificate", 5555);
			}
			$this->validateSignature($certStr, $caObj->get(), $hashAlgo);
			
			$tmpFile->delete();
			return \MTM\Certs\Factories::getCerts()->getCRT($certStr, $csrObj->getPrivateKey());
			
		} catch (\Exception $e) {
			$tmpFile->delete();
			throw $e;
		}
	}
	public function getServerAndClientCRT($csrObj, $caObj, $validDays=365, $altDns=array(), $hashAlgo="sha256")
	{
		$detail		= openssl_csr_get_subject($csrObj->get());
		//common name must be included in the alt DNS as the first item
		array_unshift($altDns, $detail["CN"]);
		$altDns		= array_unique($altDns);
		
		$sslObj		= \MTM\Certs\Factories::getTools()->getOpenSsl();
		$hashAlgo	= $sslObj->getHashAlgo($hashAlgo);
		//RSA or EC key, the key usage in the certificate depends on the type
		$keyType	= $sslObj->getKeyDetail(openssl_csr_get_public_key($csrObj->get()))->type;
		$lines		= $sslObj->getServerAndClient($altDns, $keyType);
		$tmpFile	= \MTM\FS\Factories::getFiles()->getTempFile("cnf");
		$tmpFile->setContent(implode("\n", $lines));
		
		try {
			
			$serial		= str_replace(".", "",  \MTM\Utilities\Factories::getTime()->getMicroEpoch(false));
			\MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors();//clear
			$rData		= openssl_csr_sign($csrObj->get(), $caObj->get(), array($caObj->getPrivateKey()->get(), $caObj->getPrivateKey()->getPassPhrase()), $validDays, array("config" => $tmpFile->getPathAsString(), "x509_extensions" => "server_client_cert", "digest_alg" => $hashAlgo), $serial);
			if (
				$rData instanceof \OpenSSLCertificate === false
				&& is_resource($rData) === false
			) {
				throw new \Exception("Failed to sign certificate: " . \MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors(), 5555);
			}
			$valid	= @openssl_x509_export($rData, $certStr);
			if ($valid !== true) {
				throw new \Exception("Failed to export signed certificate", 5555);
			}
			$this->validateSignature($certStr, $caObj->get(), $hashAlgo);
			
			$tmpFile->delete();
			return \MTM\Certs\Factories::getCerts()->getCRT($certStr, $csrObj->getPrivateKey());
			
		} catch (\Exception $e) {
			$tmpFile->delete();
			throw $e;
		}
	}
	protected function validateSignature($certStr, $signerStr, $hashAlgo)
	{
		//OpenSSL can produce signatures it cannot verify itself, e.g. ECDSA with SHA3 on OpenSSL 3.0
		//such a certificate is of no use, so fail here rather than when it is deployed
		if (function_exists("openssl_x509_verify") === true) {
			\MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors();//clear
			$valid	= @openssl_x509_verify($certStr, openssl_pkey_get_public($signerStr));
			if ($valid !== 1) {
				throw new \Exception("Signed certificate cannot be verified, hash algorithm: " . $hashAlgo . " may not be supported for this key type by the local OpenSSL: " . \MTM\Certs\Factories::getTools()->getOpenSsl()->getErrors(), 5555);
			}
		}
	}
	public function x509ToPkcs12($crtObj, $password=null)
	{
		if ($crtObj instanceof \MTM\Certs\Models\CRT === false) {
			throw new \Exception("Invalid input");
		} elseif ($crtObj->getParent() !== null) {
			//can be done, just have no need currently: https://www.php.net/manual/en/function.openssl-pkcs12-export.php
			throw new \Exception("Cannot handle parent certs");
		}
		$rData	= openssl_x509_read($crtObj->get());
		if (
			$rData instanceof \OpenSSLCertificate === false
			&& is_resource($rData) === false
		) {
			throw new \Exception("Failed to sign certificate", 5555);
		}
		$valid		= openssl_pkcs12_export($rData, $pkcs, array($crtObj->getPrivateKey()->get(), $crtObj->getPrivateKey()->getPassPhrase()), $password);
		if ($valid !== true) {
			throw new \Exception("Failed to export as PKCS#12");
		}
		return \MTM\Certs\Factories::getCerts()->getPKCS12(base64_encode($pkcs), $password);
	}
	public function getDetail($crtObj)
	{
		$d	= openssl_x509_parse($crtObj->get(), true);
		if (is_array($d) === true && array_key_exists("serialNumber", $d) === true) {
			
			//append as needed, there is alot of data 
			$rObj					= new \stdClass();
			$rObj->serial			= $d["serialNumber"];
			$rObj->commonName		= null;
			$rObj->country			= null;
			$rObj->state			= null;
			$rObj->city				= null;
			$rObj->orgName			= null;
			$rObj->orgUnit			= null;
			$rObj->emailAddress		= null;
			$rObj->validFrom		= null;
			$rObj->validTo			= null;
			$rObj->altDns			= array();
			$rObj->isCA				= null;
			$rObj->isRoot			= null;
			$rObj->isServer			= null;
			$rObj->isClient			= null;
			$rObj->subKey			= null;
			$rObj->authKey			= null;
			$rObj->keyType			= null; //rsa or ec
			$rObj->keyBits			= null;
			$rObj->keyCurve			= null; //null for RSA
			$rObj->signatureAlgo	= null; //e.g. RSA-SHA256, ecdsa-with-SHA384
			
			if (array_key_exists("signatureTypeSN", $d) === true && is_string($d["signatureTypeSN"]) === true) {
				$rObj->signatureAlgo	= $d["signatureTypeSN"];
			}
			try {
				$keyDetail				= \MTM\Certs\Factories::getTools()->getOpenSsl()->getKeyDetail(openssl_pkey_get_public($crtObj->get()));
				$rObj->keyType			= $keyDetail->type;
				$rObj->keyBits			= $keyDetail->bits;
				$rObj->keyCurve			= $keyDetail->curve;
			} catch (\Exception $e) {
				//not RSA or EC, leave the key attributes empty
			}
			
			if (array_key_exists("subject", $d) === true && is_array($d["subject"]) === true ) {
				$s		= $d["subject"];
				if (array_key_exists("CN", $s) === true) {
					$rObj->commonName	= $s["CN"];
				}
				if (array_key_exists("C", $s) === true) {
					$rObj->country		= $s["C"];
				}
				if (array_key_exists("ST", $s) === true) {
					$rObj->state		= $s["ST"];
				}
				if (array_key_exists("L", $s) === true) {
					$rObj->city			= $s["L"];
				}
				if (array_key_exists("O", $s) === true) {
					$rObj->orgName		= $s["O"];
				}
				if (array_key_exists("OU", $s) === true) {
					$rObj->orgUnit		= $s["OU"];
				}
				if (array_key_exists("emailAddress", $s) === true) {
					$rObj->emailAddress	= $s["emailAddress"];
				}
			}
			
			if (array_key_exists("validFrom_time_t", $d) === true && is_int($d["validFrom_time_t"]) === true ) {
				$rObj->validFrom	= $d["validFrom_time_t"];
			}
			if (array_key_exists("validTo_time_t", $d) === true && is_int($d["validTo_time_t"]) === true ) {
				$rObj->validTo		= $d["validTo_time_t"];
			}
			
			if (array_key_exists("extensions", $d) === true && is_array($d["extensions"]) === true) {
				$e		= $d["extensions"];
				
				if (array_key_exists("subjectKeyIdentifier", $e) === true && is_string($e["subjectKeyIdentifier"]) === true) {
					$rObj->subKey			= trim($e["subjectKeyIdentifier"]);
				}
				if (array_key_exists("authorityKeyIdentifier", $e) === true && is_string($e["authorityKeyIdentifier"]) === true) {
					$rObj->authKey			= trim($e["authorityKeyIdentifier"]);
					$keyStart				= strpos($rObj->authKey, "keyid:");
					if ($keyStart === 0) {
						$rObj->authKey		= trim(substr($rObj->authKey, 6));
						$keyEnd				= strpos($rObj->authKey, "\n");
						if ($keyEnd !== false) {
							$rObj->authKey		= trim(substr($rObj->authKey, 0, $keyEnd));
						}
					}
				}
				if ($rObj->authKey !== null && $rObj->subKey !== null) {
					if ($rObj->authKey === $rObj->subKey) {
						$rObj->isRoot			= true;
					} else {
						$rObj->isRoot			= false;
					}
				}
				if (array_key_exists("basicConstraints", $e) === true && is_string($e["basicConstraints"]) === true) {
					if (strpos($e["basicConstraints"], "CA:TRUE") !== false) {
						$rObj->isCA			= true;
					} elseif (strpos($e["basicConstraints"], "CA:FALSE") !== false) {
						$rObj->isCA			= false;
					}
				}
				
				if (array_key_exists("extendedKeyUsage", $e) === true && is_string($e["extendedKeyUsage"]) === true) {
					if (strpos($e["extendedKeyUsage"], "TLS Web Server Authentication") !== false) {
						$rObj->isServer		= true;
					} else {
						$rObj->isServer		= false;
					}
					if (strpos($e["extendedKeyUsage"], "TLS Web Client Authentication") !== false) {
						$rObj->isClient		= true;
					} else {
						$rObj->isClient		= false;
					}
				}

				if (array_key_exists("subjectAltName", $e) === true && is_string($e["subjectAltName"]) === true) {
					$alts		= array_map("trim", array_filter(explode("DNS:", $e["subjectAltName"])));
					foreach ($alts as $alt) {
						$rObj->altDns[]	= rtrim($alt, ",");
					}
				}
			}

			return $rObj;
			
		} else {
			throw new \Exception("Failed to get details, maybe not a valid certificate, or maybe protected");
		}
	}
	public function validateKey($crtObj, $keyObj)
	{
		$valid = openssl_x509_check_private_key($crtObj->get(), array($keyObj->get(), $keyObj->getPassPhrase()));
		if ($valid === true) {
			return true;
		} elseif ($valid === false) {
			return false;
		} else {
			throw new \Exception("Failed to validate key");
		}
	}
}