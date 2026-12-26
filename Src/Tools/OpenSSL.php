<?php
//� 2019 Martin Peter Madsen
namespace MTM\Certs\Tools;

//src: https://jamielinux.com/docs/openssl-certificate-authority/appendix/root-configuration-file.html
//src: https://www.phildev.net/ssl/opensslconf.html

class OpenSSL
{
	public function getCSR($commonName, $orgName, $orgUnit, $country, $state, $local, $email, $keyType="rsa")
	{
		$pName		= "policy_strict";
		$segs		= array();
		$segs[]		= $this->getPolicy("strict", $pName);
		$segs[]		= $this->getCaMinimal();
		$segs[]		= $this->getCaDefault($pName);
		$segs[]		= $this->getReq();
		$segs[]		= $this->getReqX509($keyType);
		$segs[]		= $this->getReqDn($commonName, $orgName, $orgUnit, $country, $state, $local, $email);
		
		return $this->stitchSegments($segs);
	}
	public function getCA()
	{
		$pName		= "policy_strict";
		$segs		= array();
		$segs[]		= $this->getPolicy("strict", $pName);
		$segs[]		= $this->getCaMinimal();
		$segs[]		= $this->getCaDefault($pName);
		$segs[]		= $this->getCaX509();
		
		return $this->stitchSegments($segs);
	}
	public function getIntermediate()
	{
		$pName		= "policy_loose";
		$segs		= array();
		$segs[]		= $this->getPolicy("loose", $pName);
		$segs[]		= $this->getCaMinimal();
		$segs[]		= $this->getCaDefault($pName);
		$segs[]		= $this->getIntermediateX509();
		
		return $this->stitchSegments($segs);
	}
	public function getServer($altDns=array(), $keyType="rsa")
	{
		$pName		= "policy_loose";
		$segs		= array();
		$segs[]		= $this->getPolicy("loose", $pName);
		$segs[]		= $this->getCaMinimal();
		$segs[]		= $this->getCaDefault($pName);
		
		$altGrp	= null;
		if (count($altDns) > 0) {
			$altGrp		= "alt_names";
			$segs[]		= $this->getAltNames($altGrp, $altDns);
		}
		$segs[]		= $this->getServerX509($altGrp, $keyType);
		
		return $this->stitchSegments($segs);
	}
	public function getClient($altDns=array(), $keyType="rsa")
	{
		$pName		= "policy_loose";
		$segs		= array();
		$segs[]		= $this->getPolicy("loose", $pName);
		$segs[]		= $this->getCaMinimal();
		$segs[]		= $this->getCaDefault($pName);
		
		$altGrp	= null;
		if (count($altDns) > 0) {
			$altGrp		= "alt_names";
			$segs[]		= $this->getAltNames($altGrp, $altDns);
		}
		$segs[]		= $this->getClientX509($altGrp, $keyType);
		
		return $this->stitchSegments($segs);
	}
	public function getServerAndClient($altDns=array(), $keyType="rsa")
	{
		$pName		= "policy_loose";
		$segs		= array();
		$segs[]		= $this->getPolicy("loose", $pName);
		$segs[]		= $this->getCaMinimal();
		$segs[]		= $this->getCaDefault($pName);
		
		$altGrp	= null;
		if (count($altDns) > 0) {
			$altGrp		= "alt_names";
			$segs[]		= $this->getAltNames($altGrp, $altDns);
		}
		$segs[]		= $this->getServerClientX509($altGrp, $keyType);
		
		return $this->stitchSegments($segs);
	}
	public function getHashAlgo($hashAlgo)
	{
		//SHA256 is the floor, MD5 / SHA1 / SHA224 are not accepted
		//SHA3 signatures require OpenSSL 1.1.1+ and are not widely supported by TLS clients
		$allowed	= array("sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512");
		if (is_string($hashAlgo) === false) {
			throw new \Exception("Invalid hash algorithm", 5555);
		}
		$hashAlgo	= strtolower(trim($hashAlgo));
		if (in_array($hashAlgo, $allowed, true) === false) {
			throw new \Exception("Hash algorithm not allowed: " . $hashAlgo . ", use one of: " . implode(", ", $allowed), 5555);
		} elseif (in_array($hashAlgo, array_map("strtolower", openssl_get_md_methods()), true) === false) {
			throw new \Exception("Hash algorithm not supported by this OpenSSL build: " . $hashAlgo, 5555);
		}
		return $hashAlgo;
	}
	public function getErrors()
	{
		//drains the OpenSSL error queue, call before an operation to clear old errors and after to get the reason
		$errs	= array();
		while (($err = openssl_error_string()) !== false) {
			$errs[]	= $err;
		}
		return implode("; ", array_unique($errs));
	}
	public function getKeyDetail($keyRes)
	{
		//input: public or private key as returned by the openssl_pkey_get_*() / openssl_csr_get_public_key() functions
		$detail		= false;
		if ($keyRes !== false && $keyRes !== null) {
			$detail	= openssl_pkey_get_details($keyRes);
		}
		if (is_array($detail) === false) {
			throw new \Exception("Failed to get key details, maybe invalid key or pass phrase", 5555);
		}

		$rObj			= new \stdClass();
		$rObj->type		= null;
		$rObj->bits		= null;
		$rObj->curve	= null;

		if (array_key_exists("bits", $detail) === true) {
			$rObj->bits		= $detail["bits"];
		}
		if (array_key_exists("rsa", $detail) === true) {
			$rObj->type		= "rsa";
		} elseif (array_key_exists("ec", $detail) === true) {
			$rObj->type		= "ec";
			if (is_array($detail["ec"]) === true && array_key_exists("curve_name", $detail["ec"]) === true) {
				$rObj->curve	= $detail["ec"]["curve_name"];
			}
		} else {
			throw new \Exception("Key type not handled, only RSA and EC keys are supported", 5555);
		}
		return $rObj;
	}
	private function getKeyUsage($role, $keyType)
	{
		//RSA keys can transport session keys (keyEncipherment), EC keys cannot.
		//EC keys sign (ECDSA) and, where encryption is needed, agree on a key (ECDH)
		if ($keyType == "rsa") {
			if ($role == "server") {
				return "digitalSignature, keyEncipherment";
			} elseif ($role == "client" || $role == "request") {
				return "nonRepudiation, digitalSignature, keyEncipherment";
			}
		} elseif ($keyType == "ec") {
			if ($role == "server") {
				return "digitalSignature";
			} elseif ($role == "client" || $role == "request") {
				return "nonRepudiation, digitalSignature, keyAgreement";
			}
		} else {
			throw new \Exception("Invalid key type: " . $keyType, 5555);
		}
		throw new \Exception("Invalid role: " . $role, 5555);
	}
	private function getCaMinimal()
	{
		//ca - sample minimal CA application
		$lines											= array();
		$lines[]	= "[ ca ]";
		$lines[]	= "default_ca						= CA_default";
		return $lines;
	}
	private function getCaDefault($policyName)
	{
		//ca - default config
		$lines											= array();
		$lines[]	= "[ CA_default ]";
		$lines[]	= "dir								= /root/ca/intermediate";
		$lines[]	= "certs							= \$dir/certs";
		$lines[]	= "crl_dir							= \$dir/crl";
		$lines[]	= "new_certs_dir					= \$dir/newcerts";
		$lines[]	= "database							= \$dir/index.txt";
		$lines[]	= "serial							= \$dir/serial";
		$lines[]	= "RANDFILE							= \$dir/private/.rand";
		$lines[]	= "private_key						= \$dir/private/intermediate.key.pem";
		$lines[]	= "certificate						= \$dir/certs/intermediate.cert.pem";
		$lines[]	= "crlnumber						= \$dir/crlnumber";
		$lines[]	= "crl								= \$dir/crl/intermediate.crl.pem";
		$lines[]	= "crl_extensions					= crl_ext";
		$lines[]	= "default_crl_days					= 30";
		$lines[]	= "default_md						= sha256";
		$lines[]	= "name_opt							= ca_default";
		$lines[]	= "cert_opt							= ca_default";
		$lines[]	= "default_days						= 7300";
		$lines[]	= "preserve							= no";
		$lines[]	= "policy							= " . $policyName;
		
		return $lines;
	}
	private function getRevocationList()
	{
		//Extension for CRLs (`man x509v3_config`).
		$lines		= array();
		$lines[]	= "[ crl_ext ]";
		$lines[]	= "authorityKeyIdentifier			= keyid:always";
		
		return $lines;
	}
	private function getReqDn($commonName, $orgName, $orgUnit, $country, $state, $local, $email, $altGrpName=null)
	{
		//https://en.wikipedia.org/wiki/Certificate_signing_request
		$lines		= array();
		$lines[]	= "[ req_distinguished_name ]";
		$lines[]	= "commonName_default				= " . $commonName;
		$lines[]	= "countryName_default				= " . $country;
		$lines[]	= "stateOrProvinceName_default		= " . $state;
		$lines[]	= "localityName_default				= " . $local;
		$lines[]	= "organizationName_default			= " . $orgName;
		$lines[]	= "organizationalUnitName_default	= " . $orgUnit;
		$lines[]	= "emailAddress_default				= " . $email;
		
		if ($altGrpName !== null) {
			$lines[]	= "subjectAltName					= @" . $altGrpName;
		}
		
		return $lines;
	}
	private function getReq()
	{
		//req - PKCS#10 certificate request and certificate generating utility.
		$lines[]	= "[ req ]";
		$lines[]	= "default_bits						= 2048";
		$lines[]	= "distinguished_name				= req_distinguished_name";
		$lines[]	= "string_mask						= utf8only";
		$lines[]	= "default_md						= sha256";
		$lines[]	= "x509_extensions					= v3_ca";
		$lines[]	= "req_extensions					= v3_req";
		
		return $lines;
	}
	private function getReqX509($keyType="rsa")
	{
		$lines[]	= "[ v3_req ]";
		$lines[]	= "basicConstraints 				= CA:FALSE";
		$lines[]	= "keyUsage 						= " . $this->getKeyUsage("request", $keyType);
		
		return $lines;
	}
	private function getCaX509()
	{
		//Extensions for a typical CA (`man x509v3_config`).
		$lines											= array();
		$lines[]	= "[ v3_ca ]";
		$lines[]	= "subjectKeyIdentifier				= hash";
		$lines[]	= "authorityKeyIdentifier			= keyid:always,issuer";
		$lines[]	= "basicConstraints					= critical, CA:true";
		$lines[]	= "keyUsage							= critical, digitalSignature, cRLSign, keyCertSign";
		
		return $lines;
	}
	private function getIntermediateX509()
	{
		//Extensions for a typical Intermediate CA (`man x509v3_config`).
		$lines[]	= "[ v3_intermediate_ca ]";
		$lines[]	= "subjectKeyIdentifier				= hash";
		$lines[]	= "authorityKeyIdentifier			= keyid:always,issuer";
		$lines[]	= "basicConstraints					= critical, CA:true, pathlen:0";
		$lines[]	= "keyUsage							= critical, digitalSignature, cRLSign, keyCertSign";
		
		return $lines;
	}
	private function getServerX509($altGrpName=null, $keyType="rsa")
	{
		$lines[]	= "[ server_cert ]";
		$lines[]	= "basicConstraints					= CA:FALSE";
		$lines[]	= "nsCertType						= server";
		$lines[]	= "nsComment						= \"MTM Server Certificate\"";
		$lines[]	= "subjectKeyIdentifier				= hash";
		$lines[]	= "authorityKeyIdentifier			= keyid,issuer:always";
		$lines[]	= "keyUsage							= critical, " . $this->getKeyUsage("server", $keyType);
		$lines[]	= "extendedKeyUsage					= serverAuth";
		if ($altGrpName !== null) {
			$lines[]	= "subjectAltName					= @" . $altGrpName;
		}
		
		return $lines;
	}
	private function getClientX509($altGrpName=null, $keyType="rsa")
	{
		$lines[]	= "[ client_cert ]";
		$lines[]	= "basicConstraints					= CA:FALSE";
		$lines[]	= "nsCertType						= client, email";
		$lines[]	= "nsComment						= \"MTM Client Certificate\"";
		$lines[]	= "subjectKeyIdentifier				= hash";
		$lines[]	= "authorityKeyIdentifier			= keyid,issuer";
		$lines[]	= "keyUsage							= critical, " . $this->getKeyUsage("client", $keyType);
		$lines[]	= "extendedKeyUsage					= clientAuth, emailProtection";
		if ($altGrpName !== null) {
			$lines[]	= "subjectAltName					= @" . $altGrpName;
		}
		
		return $lines;
	}
	private function getServerClientX509($altGrpName=null, $keyType="rsa")
	{
		$lines[]	= "[ server_client_cert ]";
		$lines[]	= "basicConstraints					= CA:FALSE";
		$lines[]	= "nsCertType						= server, client";
		$lines[]	= "nsComment						= \"MTM Server/Client Certificate\"";
		$lines[]	= "subjectKeyIdentifier				= hash";
		$lines[]	= "authorityKeyIdentifier			= keyid,issuer:always";
		$lines[]	= "keyUsage							= critical, " . $this->getKeyUsage("client", $keyType);
		$lines[]	= "extendedKeyUsage					= serverAuth, clientAuth, emailProtection";
		if ($altGrpName !== null) {
			$lines[]	= "subjectAltName					= @" . $altGrpName;
		}
		
		return $lines;
	}
	private function getPolicy($type, $grpName="policy")
	{
		$lines		= array();
		if ($type == "strict") {
			
			//The root CA should only sign intermediate certificates that match.
			$lines[]	= "[ ".$grpName." ]";
			$lines[]	= "countryName			 			= match";
			$lines[]	= "stateOrProvinceName	 			= match";
			$lines[]	= "organizationName					= match";
			$lines[]	= "organizationalUnitName  			= optional";
			$lines[]	= "commonName			  			= supplied";
			$lines[]	= "emailAddress						= optional";
			
		} elseif ($type == "loose") {
			
			//Allow the intermediate CA to sign a more diverse range of certificates.
			$lines[]	= "[ ".$grpName." ]";
			$lines[]	= "countryName					 	= optional";
			$lines[]	= "stateOrProvinceName			 	= optional";
			$lines[]	= "localityName		   				= optional";
			$lines[]	= "organizationName	   		 		= optional";
			$lines[]	= "organizationalUnitName  			= optional";
			$lines[]	= "commonName			 			= supplied";
			$lines[]	= "emailAddress						= optional";
			
		} else {
			throw new \Exception("Invalid type: " . $type);
		}

		return $lines;
	}
	private function getOnlineStatus($altGrpName=null)
	{
		//Extension for OCSP signing certificates (`man ocsp`).
		$lines[]	= "[ ocsp ]";
		$lines[]	= "basicConstraints					= CA:FALSE";
		$lines[]	= "subjectKeyIdentifier				= hash";
		$lines[]	= "authorityKeyIdentifier			= keyid,issuer";
		$lines[]	= "keyUsage							= critical, digitalSignature";
		$lines[]	= "extendedKeyUsage					= critical, OCSPSigning";
		return $lines;
	}
	private function getAltNames($altGrp, $altNames)
	{
		$lines[]	= "[ ".$altGrp." ]";
		$n=0;
		foreach ($altNames as $altName) {
			$n++;
			$lines[]	= "DNS." . $n . "\t\t= " . $altName . "\n";
		}
		return $lines;
	}
	private function stitchSegments($segs=array())
	{
		$lines	= array();
		foreach ($segs as $seg) {
			$lines		= array_merge($lines, $seg);
			$lines[]	= "";
		}
		return $lines;
	}
}