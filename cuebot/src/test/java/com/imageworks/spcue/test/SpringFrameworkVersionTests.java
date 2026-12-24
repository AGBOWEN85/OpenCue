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

package com.imageworks.spcue.test;

import org.junit.Test;
import org.springframework.core.SpringVersion;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Guards against regressing the Spring Framework version below the release that fixes
 * CVE-2022-22950 (5.2.20.RELEASE on the 5.2.x line).
 */
public class SpringFrameworkVersionTests {

    private static final int[] MINIMUM_VERSION = {5, 2, 20};

    @Test
    public void testSpringFrameworkVersionIsPatched() {
        String version = SpringVersion.getVersion();
        assertNotNull("Unable to determine the Spring Framework version", version);
        assertTrue("Spring Framework " + version + " is older than 5.2.20.RELEASE",
                compare(parse(version), MINIMUM_VERSION) >= 0);
    }

    private static int[] parse(String version) {
        String[] parts = version.split("[.\\-]");
        int[] result = new int[3];
        for (int i = 0; i < 3 && i < parts.length; i++) {
            result[i] = Integer.parseInt(parts[i]);
        }
        return result;
    }

    private static int compare(int[] a, int[] b) {
        for (int i = 0; i < 3; i++) {
            if (a[i] != b[i]) {
                return Integer.compare(a[i], b[i]);
            }
        }
        return 0;
    }
}
