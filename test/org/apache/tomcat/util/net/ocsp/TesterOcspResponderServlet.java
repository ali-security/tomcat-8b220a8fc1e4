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
import java.io.InputStream;

import javax.servlet.ServletException;
import javax.servlet.ServletOutputStream;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.apache.tomcat.util.net.ocsp.TesterOcspResponder.OcspResponse;

/*
 * An OCSP responder that returns the same, fixed, response to every request. Only responses that do not have to be
 * signed (OCSP responses with a non-successful response status) and responder failures are supported. Signed responses
 * that report the status of individual certificates are provided by the OpenSSL ocsp tool (see TesterOcspResponder).
 */
public class TesterOcspResponderServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    public static final String INIT_FIXED_RESPONSE = "fixedResponse";

    private static final String OCSP_RESPONSE_CONTENT_TYPE = "application/ocsp-response";

    // RFC 6960 OCSPResponseStatus values
    private static final int OCSP_RESPONSE_STATUS_TRY_LATER = 3;
    private static final int OCSP_RESPONSE_STATUS_UNAUTHORIZED = 6;

    private OcspResponse fixedResponse;


    @Override
    public void init() throws ServletException {
        String fixedResponseValue = getInitParameter(INIT_FIXED_RESPONSE);
        if (fixedResponseValue == null) {
            throw new ServletException("No fixed response configured");
        }
        fixedResponse = OcspResponse.valueOf(fixedResponseValue);
    }


    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        // The DER encoded request is part of the URL. It is not required to generate a fixed response.
        processOscpRequest(resp);
    }


    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        // The DER encoded request is the request body. It is not required to generate a fixed response.
        byte[] buf = new byte[1024];
        try (InputStream is = req.getInputStream()) {
            while (is.read(buf) > 0) {
                // Ignore any data read
            }
        }
        processOscpRequest(resp);
    }


    private void processOscpRequest(HttpServletResponse resp) throws ServletException, IOException {
        switch (fixedResponse) {
            case TRY_LATER:
                writeResponse(resp, OCSP_RESPONSE_STATUS_TRY_LATER);
                break;
            case UNAUTHORIZED:
                writeResponse(resp, OCSP_RESPONSE_STATUS_UNAUTHORIZED);
                break;
            case INTERNAL_ERROR:
                throw new ServletException("Internal error");
        }
    }


    /*
     * OCSPResponse ::= SEQUENCE {
     *     responseStatus  OCSPResponseStatus,
     *     responseBytes   [0] EXPLICIT ResponseBytes OPTIONAL }
     *
     * For a non-successful response status there are no response bytes so the DER encoding is a SEQUENCE that contains
     * a single ENUMERATED.
     */
    private static void writeResponse(HttpServletResponse resp, int responseStatus) throws IOException {
        byte[] ocspResponse = new byte[] { 0x30, 0x03, 0x0A, 0x01, (byte) responseStatus };
        resp.setContentType(OCSP_RESPONSE_CONTENT_TYPE);
        resp.setContentLength(ocspResponse.length);
        ServletOutputStream os = resp.getOutputStream();
        os.write(ocspResponse);
        os.flush();
    }
}
