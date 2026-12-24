
/*
 * Copyright Contributors to the OpenCue Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 */

package com.imageworks.spcue.servlet;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Objects;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.LogManager;
import org.springframework.web.servlet.FrameworkServlet;

import com.imageworks.spcue.BuildableJob;
import com.imageworks.spcue.service.JobLauncher;
import com.imageworks.spcue.service.JobSpec;

/**
 * JobLaunchServlet accepts the Job spec XML via POST method and queues it for launch.
 */
@SuppressWarnings("serial")
public class JobLaunchServlet extends FrameworkServlet {

    private static final Logger logger = LogManager.getLogger(JobLaunchServlet.class);

    private static final String BEARER_PREFIX = "Bearer ";

    private JobLauncher jobLauncher;

    /** Shared secret required from callers of /launch. Empty means the endpoint is disabled. */
    private byte[] authToken = new byte[0];

    @Override
    public void initFrameworkServlet() throws ServletException {
        jobLauncher = (JobLauncher) Objects.requireNonNull(this.getWebApplicationContext())
                .getBean("jobLauncher");
        String token = this.getWebApplicationContext().getEnvironment()
                .getProperty("job_launch.auth_token", "");
        if (token == null || token.trim().isEmpty()) {
            logger.warn("job_launch.auth_token is not configured; /launch will reject all "
                    + "requests. Set CUEBOT_JOB_LAUNCH_AUTH_TOKEN to enable job submission.");
        } else {
            authToken = token.trim().getBytes(StandardCharsets.UTF_8);
        }
    }

    /**
     * Verifies the caller presented the configured shared secret as "Authorization: Bearer
     * &lt;token&gt;". Fails closed when no secret is configured.
     */
    private boolean isAuthorized(HttpServletRequest request) {
        if (authToken.length == 0) {
            return false;
        }
        String header = request.getHeader("Authorization");
        if (header == null || !header.regionMatches(true, 0, BEARER_PREFIX, 0,
                BEARER_PREFIX.length())) {
            return false;
        }
        byte[] presented = header.substring(BEARER_PREFIX.length()).trim()
                .getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(authToken, presented);
    }

    @Override
    protected void doService(HttpServletRequest request, HttpServletResponse response)
            throws Exception {

        if (!isAuthorized(request)) {
            logger.warn("Rejected unauthenticated job launch request from " + request.getRemoteAddr());
            response.setHeader("WWW-Authenticate", "Bearer");
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized");
            return;
        }

        try {
            JobSpec spec = jobLauncher.parse(request.getParameter("payload"));
            jobLauncher.queueAndLaunch(spec);

            StringBuilder sb = new StringBuilder(4096);
            for (BuildableJob job : spec.getJobs()) {
                sb.append(job.detail.name);
                sb.append(",");
            }
            sendResponse(response, "SUCCESS " + sb.toString());
        } catch (Exception e) {
            logger.debug("Misc error", e);
            sendResponse(response, "FAILED " + e.getMessage());
        }
    }

    private void sendResponse(HttpServletResponse response, String message) {
        response.setContentLength(message.length());
        try {
            response.getOutputStream().println(message);
        } catch (IOException e) {
            // failed to send response, just eat it.
        }
    }
}
