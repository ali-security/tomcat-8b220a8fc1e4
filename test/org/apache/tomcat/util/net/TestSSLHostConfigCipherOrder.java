/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.openssl.ciphers.OpenSSLCipherConfigurationParser;

/*
 * The configured cipher order must be respected (TLS 1.3 cipher suites first) so that, with honorCipherOrder, the
 * server does not end up preferring a weaker cipher than the one configured first.
 */
public class TestSSLHostConfigCipherOrder {

    private static final String CIPHER_SUITES =
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384";

    private static final String[] CIPHERS_12 = new String[] {
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_128_GCM_SHA256" };


    @Test
    public void testConfiguredOrderRespected() {
        doTestOrder(CIPHERS_12);
    }


    @Test
    public void testReversedConfiguredOrderRespected() {
        String[] reversed = new String[CIPHERS_12.length];
        for (int i = 0; i < CIPHERS_12.length; i++) {
            reversed[i] = CIPHERS_12[CIPHERS_12.length - 1 - i];
        }
        doTestOrder(reversed);
    }


    private void doTestOrder(String[] ciphers12) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setCipherSuites(CIPHER_SUITES);
        sslHostConfig.setCiphers(String.join(",", ciphers12));

        List<String> expected = new ArrayList<>();
        expected.addAll(OpenSSLCipherConfigurationParser.convertForJSSE(
                OpenSSLCipherConfigurationParser.parse(CIPHER_SUITES)));
        expected.addAll(OpenSSLCipherConfigurationParser.convertForJSSE(sslHostConfig.getCipherList()));

        List<String> actual = sslHostConfig.getJsseCipherNames();
        Assert.assertEquals(expected, actual);

        // TLS 1.3 cipher suites first, in configured order
        Assert.assertEquals("TLS_CHACHA20_POLY1305_SHA256", actual.get(0));
        Assert.assertEquals("TLS_AES_128_GCM_SHA256", actual.get(1));
        Assert.assertEquals("TLS_AES_256_GCM_SHA384", actual.get(2));

        // Then the TLS 1.2 ciphers in configured order
        int previous = -1;
        for (String cipher : ciphers12) {
            int index = actual.indexOf(cipher);
            Assert.assertTrue(cipher + " missing", index > -1);
            Assert.assertTrue(cipher + " out of configured order", index > previous);
            previous = index;
        }
    }
}
