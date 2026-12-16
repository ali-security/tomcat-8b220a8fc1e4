/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.ocsp;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.tomcat.util.net.ocsp.TesterOcspResponder.OcspResponse;

/*
 * An OCSP response with a response status of unauthorized is not soft-failable (consistent with JSSE) so the handshake
 * must fail regardless of the soft-fail setting.
 */
@RunWith(Parameterized.class)
public class TestOcspSoftFailUnauthorized extends OcspBaseTest {

    private static TesterOcspResponder ocspResponder;

    @BeforeClass
    public static void startOcspResponder() {
        ocspResponder = new TesterOcspResponder();
        ocspResponder.setFixedResponse(OcspResponse.UNAUTHORIZED);
        try {
            ocspResponder.start();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }


    @AfterClass
    public static void stopOcspResponder() {
        if (ocspResponder != null) {
            ocspResponder.stop();
            ocspResponder = null;
        }
    }


    @Parameters(name = "{0} with OpenSSL trust {2}: softFail {4}, clientOk {5}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        Collection<Object[]> baseData = OcspBaseTest.parameters();

        for (Object[] base : baseData) {
            for (Boolean softFail : booleans) {
                for (Boolean clientCertValid : booleans) {
                    parameterSets.add(new Object[] { base[0], base[1], base[2], base[3], softFail, clientCertValid });
                }
            }
        }
        return parameterSets;
    }

    @Parameter(4)
    public Boolean softFail;

    @Parameter(5)
    public boolean clientCertValid;

    @Test
    public void test() throws Exception {
        Assume.assumeNotNull(ocspResponder);
        /*
         * Tomcat Native 1.3.x does not set a verification error for an OCSP response with a non-successful response
         * status so, with OpenSSL trust, it accepts an unauthorized response. That behaviour is in the native library,
         * not in Tomcat.
         */
        Assume.assumeFalse("Tomcat Native accepts non-successful OCSP response statuses",
                "OpenSSL".equals(connectorName) && useOpenSSLTrust);
        try {
            doTest(clientCertValid, true, ClientCertificateVerification.ENABLED, false, softFail);
            Assert.fail("Handshake did not fail when expected to do so.");
        } catch (IOException expected) {
            // Handshake failed as expected
        }
    }
}
