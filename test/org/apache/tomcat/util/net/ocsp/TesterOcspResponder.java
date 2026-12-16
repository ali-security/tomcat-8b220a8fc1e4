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

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.Reader;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.Wrapper;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.net.TesterSupport;

/*
 * The OpenSSL ocsp tool is great, but it does generate a lot of output. That output needs to be swallowed, else the
 * process will freeze when the output buffers (stdout and stderr) are full.
 *
 * There is a command line option to redirect stdout (which could be redirected to /dev/null), but there is no option to
 * redirect stderr. Therefore, this class uses a couple of dedicated threads to read stdout and stderr. By default, the
 * output is ignored, but it can be dumped to Java's stdout/stderr if required for debugging purposes.
 *
 * The OpenSSL ocsp tool can't be configured to return error responses. If a fixed response is configured, an embedded
 * Tomcat instance hosting TesterOcspResponderServlet is used instead of the OpenSSL ocsp tool.
 */
public class TesterOcspResponder {

    private static List<String> ocspArgs = Arrays.asList("ocsp", "-port", "8888", "-text", "-index",
            TesterSupport.DB_INDEX, "-CA", TesterSupport.CA_CERT_PEM, "-rkey", TesterSupport.OCSP_RESPONDER_RSA_KEY,
            "-rsigner", TesterSupport.OCSP_RESPONDER_RSA_CERT, "-nmin", "60");

    private Process p;

    private OcspResponse fixedResponse;

    private File catalinaBase;
    private Tomcat ocspResponder;

    public void setFixedResponse(OcspResponse fixedResponse) {
        this.fixedResponse = fixedResponse;
    }

    public void start() throws IOException {
        if (p != null || ocspResponder != null) {
            throw new IllegalStateException("Already started");
        }

        if (fixedResponse != null) {
            startFixedResponder();
            return;
        }

        String openSSLPath = System.getProperty("tomcat.test.openssl.path");
        String openSSLLibPath = null;
        if (openSSLPath == null || openSSLPath.length() == 0) {
            openSSLPath = "openssl";
        } else {
            // Explicit OpenSSL path may also need explicit lib path
            // (e.g. Gump needs this)
            openSSLLibPath = openSSLPath.substring(0, openSSLPath.lastIndexOf('/'));
            openSSLLibPath = openSSLLibPath + "/../:" + openSSLLibPath + "/../lib:" + openSSLLibPath + "/../lib64";
        }
        List<String> cmd = new ArrayList<>();
        cmd.add(openSSLPath);
        cmd.addAll(ocspArgs);

        ProcessBuilder pb = new ProcessBuilder(cmd.toArray(new String[0]));

        if (openSSLLibPath != null) {
            Map<String,String> env = pb.environment();
            String libraryPath = env.get("LD_LIBRARY_PATH");
            if (libraryPath == null) {
                libraryPath = openSSLLibPath;
            } else {
                libraryPath = libraryPath + ":" + openSSLLibPath;
            }
            env.put("LD_LIBRARY_PATH", libraryPath);
        }

        p = pb.start();

        redirect(new BufferedReader(new InputStreamReader(p.getInputStream())) , System.out, true);
        redirect(new BufferedReader(new InputStreamReader(p.getErrorStream())), System.err, true);

        Assert.assertTrue(p.isAlive());
    }

    private void startFixedResponder() throws IOException {
        ocspResponder = new Tomcat();

        Connector connector = new Connector("HTTP/1.1");
        connector.setPort(8888);
        connector.setThrowOnFailure(true);
        // JSSE uses GET requests with the base64 encoded OCSP request in the path
        connector.setEncodedSolidusHandling("passthrough");
        ocspResponder.getService().addConnector(connector);

        // Create a temporary directory structure for the OCSP responder
        File tempBase = new File(System.getProperty("tomcat.test.temp", "output/tmp"));
        if (!tempBase.mkdirs() && !tempBase.isDirectory()) {
            throw new IllegalStateException("Unable to create tempBase");
        }

        // Create and configure CATALINA_BASE
        Path tempBasePath = FileSystems.getDefault().getPath(tempBase.getAbsolutePath());
        catalinaBase = Files.createTempDirectory(tempBasePath, "ocsp").toFile();
        if (!catalinaBase.isDirectory()) {
            throw new IllegalStateException("Unable to create CATALINA_BASE for OCSP responder");
        }
        ocspResponder.setBaseDir(catalinaBase.getAbsolutePath());

        // Create and configure a web apps directory
        File appBase = new File(catalinaBase, "webapps");
        if (!appBase.exists() && !appBase.mkdir()) {
            throw new IllegalStateException("Unable to create appBase for OCSP responder");
        }
        ocspResponder.getHost().setAppBase(appBase.getAbsolutePath());

        // Configure the ROOT web application
        // No file system docBase required
        Context ctx = ocspResponder.addContext("", null);
        Wrapper w = Tomcat.addServlet(ctx, "responder", new TesterOcspResponderServlet());
        ctx.addServletMappingDecoded("/", "responder");
        w.addInitParameter(TesterOcspResponderServlet.INIT_FIXED_RESPONSE, fixedResponse.toString());

        // Start the responder
        try {
            ocspResponder.start();
        } catch (LifecycleException e) {
            throw new IOException(e);
        }
    }

    public void stop() {
        if (ocspResponder != null) {
            stopFixedResponder();
            return;
        }
        if (p == null) {
            throw new IllegalStateException("Not started");
        }
        p.destroy();

        try {
            if (!p.waitFor(30, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Failed to stop");
            }
        } catch (InterruptedException e) {
            throw new IllegalStateException("Interrupted while waiting to stop", e);
        }
    }


    private void stopFixedResponder() {
        try {
            ocspResponder.stop();
        } catch (LifecycleException e) {
            // Good enough for testing
            e.printStackTrace();
        }
        try {
            ocspResponder.destroy();
        } catch (LifecycleException e) {
            // Good enough for testing
            e.printStackTrace();
        }
        ocspResponder = null;
        if (catalinaBase != null) {
            ExpandWar.deleteDir(catalinaBase);
            catalinaBase = null;
        }
    }


    private void redirect(final Reader r, final PrintStream os, final boolean swallow) {
        /*
         * InputStream will close when process ends. Thread will exit once stream closes.
         */
        new Thread( () -> {
            char[] cbuf = new char[1024];
            try {
                int read;
                while ((read = r.read(cbuf)) > 0) {
                    if (!swallow) {
                        os.print(new String(cbuf, 0, read));
                    }
                }
            } catch (IOException ignore) {
                // Ignore
            }

        }).start();
    }


    /*
     * Fixed responses supported by TesterOcspResponderServlet.
     */
    public enum OcspResponse {
        TRY_LATER,
        INTERNAL_ERROR,
        UNAUTHORIZED
    }
}
