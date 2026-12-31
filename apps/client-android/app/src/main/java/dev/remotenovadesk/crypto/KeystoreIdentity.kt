// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Hardware-backed ECDSA P-256 (secp256r1) device identity stored in
 * Android Keystore StrongBox (with automatic TEE fallback).
 *
 * Private key bytes NEVER leave secure hardware.
 */
object KeystoreIdentity {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS = "rnova_device_identity_p256_v1"

    enum class SecurityLevel { STRONGBOX, TEE, SOFTWARE }

    fun ensureIdentityKey(requireBiometric: Boolean = false): SecurityLevel {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        if (!ks.containsAlias(ALIAS)) {
            try {
                generate(strongBox = true, requireBiometric = requireBiometric)
            } catch (_: StrongBoxUnavailableException) {
                generate(strongBox = false, requireBiometric = requireBiometric)
            }
        }
        val entry = ks.getEntry(ALIAS, null) as KeyStore.PrivateKeyEntry
        val factory = KeyFactory.getInstance(entry.privateKey.algorithm, PROVIDER)
        val info = factory.getKeySpec(entry.privateKey, KeyInfo::class.java)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> SecurityLevel.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> SecurityLevel.TEE
                else -> SecurityLevel.SOFTWARE
            }
        } else {
            SecurityLevel.TEE
        }
    }

    private fun generate(strongBox: Boolean, requireBiometric: Boolean) {
        val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(strongBox)
        if (requireBiometric && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationRequired(true)
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    fun signTranscript(data: ByteArray): ByteArray {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        val key = ks.getKey(ALIAS, null) as java.security.PrivateKey
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(data)
            sign()
        }
    }
}
