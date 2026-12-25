<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Network\Failover;

use RuntimeException;

/**
 * Generates ephemeral self-signed X.509 certificates for outer TLS 1.3 transport encapsulation.
 *
 * Security model: Outer TLS protects against public Wi-Fi DPI/middlebox interference; peer identity
 * and forward secrecy are cryptographically enforced by the INNER mutual Ed25519+X25519 AEAD handshake
 * so a captive portal or TLS-intercepting proxy can never spoof or decrypt Rigmesh peer traffic.
 */
final class TlsCertificateGenerator
{
    private const string MINIMAL_OPENSSL_CNF = <<<'CNF'
[req]
distinguished_name = req_distinguished_name
prompt = no

[req_distinguished_name]
CN = rigmesh.local
CNF;

    /**
     * Generate a temporary combined PEM file (cert + private key) and return its path.
     * Caller is responsible for deleting the file on server shutdown.
     */
    public static function createEphemeralPem(string $commonName = 'rigmesh.local', int $days = 2): string
    {
        if (!extension_loaded('openssl')) {
            throw new RuntimeException('OpenSSL extension is required for TLS transport wrapping.');
        }

        // Write a minimal openssl.cnf so Windows PHP installations without a system OPENSSL_CONF work reliably.
        $cnfPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-openssl-' . bin2hex(random_bytes(8)) . '.cnf';
        if (file_put_contents($cnfPath, self::MINIMAL_OPENSSL_CNF) === false) {
            throw new RuntimeException('Failed to write temporary OpenSSL config.');
        }

        try {
            $privKey = @openssl_pkey_new([
                'config' => $cnfPath,
                'private_key_type' => OPENSSL_KEYTYPE_EC,
                'curve_name' => 'prime256v1',
            ]);
            if ($privKey === false) {
                $privKey = @openssl_pkey_new([
                    'config' => $cnfPath,
                    'private_key_bits' => 2048,
                    'private_key_type' => OPENSSL_KEYTYPE_RSA,
                ]);
            }
            if ($privKey === false) {
                throw new RuntimeException('Failed to generate ephemeral TLS private key.');
            }

            $csr = @openssl_csr_new(
                ['commonName' => $commonName],
                $privKey,
                ['config' => $cnfPath, 'digest_alg' => 'sha256'],
            );
            if ($csr === false) {
                throw new RuntimeException('Failed to generate ephemeral TLS CSR.');
            }

            $cert = @openssl_csr_sign(
                $csr,
                null,
                $privKey,
                max(1, $days),
                ['config' => $cnfPath, 'digest_alg' => 'sha256'],
            );
            if ($cert === false) {
                throw new RuntimeException('Failed to sign ephemeral TLS certificate.');
            }

            $certPem = '';
            $keyPem = '';
            if (
                !openssl_x509_export($cert, $certPem)
                || !openssl_pkey_export($privKey, $keyPem, null, ['config' => $cnfPath])
            ) {
                throw new RuntimeException('Failed to export ephemeral TLS PEM material.');
            }
        } finally {
            @unlink($cnfPath);
        }

        $path = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-tls-' . bin2hex(random_bytes(8)) . '.pem';
        if (file_put_contents($path, $certPem . $keyPem) === false) {
            throw new RuntimeException('Failed to write ephemeral TLS PEM file.');
        }
        @chmod($path, 0600);

        return $path;
    }
}
