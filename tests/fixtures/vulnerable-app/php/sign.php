<?php
$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA256);
$jwt = JWT::encode($payload, $key, 'RS256');
