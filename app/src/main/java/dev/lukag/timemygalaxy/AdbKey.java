package dev.lukag.timemygalaxy;

import android.content.Context;
import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;

/**
 * The app's own ADB identity, so a root shell over the local adb port does not
 * depend on Shizuku. adbd only trusts keys in /data/misc/adb/adb_keys; the
 * exploit's root is what puts this one there, which is why the pairing dialog
 * never has to appear (and is why an unlucky first prompt costs nothing).
 */
final class AdbKey {

    private static final String FILE = "adb-key.pk8";
    /** adb's RSAPublicKey struct: 64 modulus words of 32 bits. */
    private static final int WORDS = 64;
    private static final int STRUCT = 4 + 4 + WORDS * 4 + WORDS * 4 + 4;
    private static final String COMMENT = "timemygalaxy";

    private final PrivateKey key;
    private final byte[] publicBlob;

    private AdbKey(PrivateKey key, byte[] publicBlob) {
        this.key = key;
        this.publicBlob = publicBlob;
    }

    static synchronized AdbKey load(Context context) throws Exception {
        File file = new File(context.getFilesDir(), FILE);
        if (file.isFile()) {
            try {
                return fromPkcs8(read(file));
            } catch (Exception ignored) {
                // A half-written file is replaced rather than blocked on. The
                // old key is still in adb_keys and the port is set up for it,
                // so the transport must not keep claiming it is ready: adbd
                // would reject every handshake with the new key and the app
                // would fall back to Shizuku for good with nothing retrying
                // the setup script.
                file.delete();
                AdbBridge.setSetupDone(context, false);
                AdbBridge.invalidate();
            }
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        byte[] pkcs8 = pair.getPrivate().getEncoded();
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(pkcs8);
            out.getFD().sync();
        }
        return fromPkcs8(pkcs8);
    }

    private static AdbKey fromPkcs8(byte[] pkcs8) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("RSA");
        PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        java.security.interfaces.RSAPrivateCrtKey crt =
                (java.security.interfaces.RSAPrivateCrtKey) privateKey;
        BigInteger n = crt.getModulus();
        BigInteger e = crt.getPublicExponent();
        RSAPublicKey pub = (RSAPublicKey) factory.generatePublic(
                new java.security.spec.RSAPublicKeySpec(n, e));
        return new AdbKey(privateKey, encode(pub));
    }

    /** ASN.1 DigestInfo for SHA-1, the prefix adbd's RSA_verify expects. */
    private static final byte[] SHA1_DIGEST_INFO = {
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a,
            0x05, 0x00, 0x04, 0x14};

    /**
     * Sign the 20-byte token adbd sends. adbd verifies with RSA_verify(NID_sha1,
     * token, 20, ...), which does not hash: it treats the token as the SHA-1
     * digest and expects PKCS#1 v1.5 over DigestInfo || token. SHA1withRSA
     * would hash the token first, and adbd then rejects every signature and just
     * asks again, which is what "authentication did not complete" looked like.
     */
    byte[] sign(byte[] token) throws Exception {
        byte[] digest = new byte[SHA1_DIGEST_INFO.length + token.length];
        System.arraycopy(SHA1_DIGEST_INFO, 0, digest, 0, SHA1_DIGEST_INFO.length);
        System.arraycopy(token, 0, digest, SHA1_DIGEST_INFO.length, token.length);
        try {
            Signature signer = Signature.getInstance("NONEwithRSA");
            signer.initSign(key);
            signer.update(digest);
            return signer.sign();
        } catch (java.security.NoSuchAlgorithmException e) {
            // Same block, through the padding cipher: PKCS#1 v1.5 with a private
            // key is exactly a signature, so this needs no SHA-1 support at all.
            javax.crypto.Cipher rsa = javax.crypto.Cipher.getInstance("RSA/ECB/PKCS1Padding");
            rsa.init(javax.crypto.Cipher.ENCRYPT_MODE, key);
            return rsa.doFinal(digest);
        }
    }

    byte[] publicBlob() {
        return publicBlob;
    }

    /** One line for /data/misc/adb/adb_keys. */
    String publicLine() {
        return Base64.encodeToString(publicBlob, Base64.NO_WRAP) + " " + COMMENT;
    }

    /**
     * adb's wire format, 524 bytes: the modulus size in 32-bit words (64, not a
     * byte length), n0inv, the modulus least-significant word first, R^2 mod n
     * the same way, and the public exponent. Built by hand because Java has no
     * way to emit it; adbd drops anything it cannot parse and asks the user to
     * authorize instead, which is how a wrong field here looks on the phone.
     */
    private static byte[] encode(RSAPublicKey pub) {
        BigInteger n = pub.getModulus();
        BigInteger r = BigInteger.ONE.shiftLeft(2048);
        BigInteger rr = r.multiply(r).mod(n);
        int n0 = n.and(BigInteger.valueOf(0xFFFFFFFFL)).intValue();
        int inv = n0;
        for (int i = 0; i < 5; i++) {
            inv *= 2 - n0 * inv;
        }
        ByteBuffer buffer = ByteBuffer.allocate(STRUCT).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(WORDS);
        buffer.putInt(-inv);
        buffer.put(le(n, WORDS * 4));
        buffer.put(le(rr, WORDS * 4));
        buffer.putInt(pub.getPublicExponent().intValue());
        return buffer.array();
    }

    private static byte[] le(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[length];
        int copy = Math.min(raw.length, length);
        for (int i = 0; i < copy; i++) {
            out[i] = raw[raw.length - 1 - i];
        }
        return out;
    }

    private static byte[] read(File file) throws IOException {
        try (InputStream in = new FileInputStream(file)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) > 0) {
                out.write(buffer, 0, n);
            }
            return out.toByteArray();
        }
    }
}
