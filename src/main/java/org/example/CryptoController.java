package org.example;

import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

@RestController
@CrossOrigin(origins = "*")
public class CryptoController {

    @GetMapping("/crypto")
    public Map<String, String> getCrypto() throws Exception {

        String message = "Hello from  kiran ";

        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);

        KeyPair pair = keyGen.generateKeyPair();

        PrivateKey privateKey = pair.getPrivate();
        PublicKey publicKey = pair.getPublic();


        String privateKeyPEM =
                convertToPEM(privateKey.getEncoded(), "PRIVATE KEY");

        String publicKeyPEM =
                convertToPEM(publicKey.getEncoded(), "PUBLIC KEY");

        Signature signer = Signature.getInstance("RSASSA-PSS");

        PSSParameterSpec spec = new PSSParameterSpec(
                "SHA-512",
                "MGF1",
                new MGF1ParameterSpec("SHA-512"),
                64,
                1
        );

        signer.setParameter(spec);

        signer.initSign(privateKey);

        signer.update(message.getBytes(StandardCharsets.UTF_8));

        byte[] signatureBytes = signer.sign();

        String signatureBase64 =
                Base64.getEncoder().encodeToString(signatureBytes);

        Signature verifier = Signature.getInstance("RSASSA-PSS");

        verifier.setParameter(spec);

        verifier.initVerify(publicKey);

        verifier.update(message.getBytes(StandardCharsets.UTF_8));

        boolean isValid = verifier.verify(signatureBytes);


        Map<String, String> result = new HashMap<>();

        result.put("message", message);
        result.put("publicKey", publicKeyPEM);
        result.put("privateKey", privateKeyPEM);
        result.put("signature", signatureBase64);

        result.put(
                "verification",
                isValid ? "Signature Valid" : "Signature Invalid"
        );

        return result;
    }

    private String convertToPEM(byte[] keyBytes, String type) {

        String base64 =
                Base64.getMimeEncoder(64, new byte[]{'\n'})
                        .encodeToString(keyBytes);

        return "-----BEGIN " + type + "-----\n"
                + base64
                + "\n-----END " + type + "-----";
    }
}