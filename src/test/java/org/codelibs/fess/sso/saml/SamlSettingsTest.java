/*
 * Copyright 2012-2025 CodeLibs Project and the Others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific language
 * governing permissions and limitations under the License.
 */
package org.codelibs.fess.sso.saml;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.codelibs.fess.mylasta.direction.FessConfig;
import org.codelibs.fess.unit.LogCapturingAppender;
import org.codelibs.fess.util.ComponentUtil;
import org.codelibs.fess.util.TestConfigEnv;
import org.codelibs.saml4j.SamlConfig;
import org.codelibs.saml4j.SamlConfigException;
import org.dbflute.utflute.mocklet.MockletHttpServletRequest;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.lastaflute.web.login.credential.LoginCredential;

/**
 * Where the {@code saml.*} settings are read from: system.properties, {@code -Dfess.system.<key>} and
 * {@code FESS_SYSTEM_<KEY>}, in the order the administration screen of Fess shows them.
 */
public class SamlSettingsTest extends SamlTestCase {

    private final Map<String, String> environment = new HashMap<>();

    @Override
    protected void setUp(final TestInfo testInfo) throws Exception {
        super.setUp(testInfo);
        ComponentUtil.setFessConfig(new FessConfig.SimpleImpl() {
            private static final long serialVersionUID = 1L;
        });
        clearOptions();
        TestConfigEnv.set(environment);
    }

    @Override
    protected void tearDown(final TestInfo testInfo) throws Exception {
        clearOptions();
        TestConfigEnv.reset();
        super.tearDown(testInfo);
    }

    private static void clearOptions() {
        for (final String name : new ArrayList<>(System.getProperties().stringPropertyNames())) {
            if (name.startsWith("fess.system.saml.")) {
                System.clearProperty(name);
            }
        }
    }

    private static void option(final String key, final String value) {
        System.setProperty("fess.system." + key, value);
    }

    private void variable(final String name, final String value) {
        environment.put(name, value);
        TestConfigEnv.set(environment);
    }

    /** An authenticator that sees the environment of the test instead of the one of the process. */
    private SamlAuthenticator authenticator() {
        registerSystemHelper();
        return withDefaultSettings(new SamlAuthenticator() {
            @Override
            protected Set<String> getEnvironmentVariableNames() {
                return environment.keySet();
            }
        });
    }

    private void assertLogsIn(final SamlAuthenticator authenticator) {
        final MockletHttpServletRequest request = getMockRequest();
        final String requestId = startLogin(authenticator, request);
        post(request, signedResponse(requestId, null));

        final LoginCredential credential = authenticator.getLoginCredential();

        Assertions.assertInstanceOf(SamlCredential.class, credential);
        assertEquals(USER, ((SamlCredential) credential).getUserId());
    }

    @Test
    public void test_loginWithSettingsGivenByEnvironmentVariables() {
        variable("FESS_SYSTEM_SAML_IDP_ENTITYID", TestIdp.IDP);
        variable("FESS_SYSTEM_SAML_IDP_SINGLE_SIGN_ON_SERVICE_URL", TestIdp.SSO);
        variable("FESS_SYSTEM_SAML_IDP_X509CERT", TestIdp.pem("idp"));
        variable("FESS_SYSTEM_SAML_SP_BASE_URL", BASE_URL);

        assertLogsIn(authenticator());
    }

    @Test
    public void test_loginWithSettingsGivenByJvmOptions() {
        option("saml.idp.entityid", TestIdp.IDP);
        option("saml.idp.single_sign_on_service.url", TestIdp.SSO);
        option("saml.idp.x509cert", TestIdp.pem("idp"));
        option("saml.sp.base.url", BASE_URL);

        assertLogsIn(authenticator());
    }

    @Test
    public void test_everyKeyOfTheLibraryCanBeGivenByAVariable() throws Exception {
        final Field field = SamlConfig.class.getDeclaredField("KEYS");
        field.setAccessible(true);
        @SuppressWarnings("unchecked")
        final Set<String> keys = new TreeSet<>((Set<String>) field.get(null));
        for (final String key : keys) {
            variable("FESS_SYSTEM_SAML_" + key.replace('.', '_').toUpperCase(java.util.Locale.ROOT), "value of " + key);
        }

        final Map<String, String> params = authenticator().buildProperties();

        for (final String key : keys) {
            // the single logout service URL of the SP is dropped only without the one of the IdP, which is given here
            assertEquals("value of " + key, params.get(key));
        }
    }

    @Test
    public void test_precedenceOfTheSources() {
        final SamlAuthenticator authenticator = authenticator();
        variable("FESS_SYSTEM_SAML_IDP_ENTITYID", "variable");
        assertEquals("variable", authenticator.buildProperties().get("idp.entityid"));

        // an empty option does not hide the variable
        option("saml.idp.entityid", "");
        assertEquals("variable", authenticator.buildProperties().get("idp.entityid"));

        // an option with a value wins over the variable
        option("saml.idp.entityid", "option");
        assertEquals("option", authenticator.buildProperties().get("idp.entityid"));

        // system.properties wins over both, even with an empty value
        ComponentUtil.getSystemProperties().setProperty("saml.idp.entityid", "stored");
        assertEquals("stored", authenticator.buildProperties().get("idp.entityid"));
        ComponentUtil.getSystemProperties().setProperty("saml.idp.entityid", "");
        assertEquals("", authenticator.buildProperties().get("idp.entityid"));
    }

    @Test
    public void test_theBaseUrlGivenOutsideSystemPropertiesBuildsTheUrls() {
        variable("FESS_SYSTEM_SAML_SP_BASE_URL", "https://variable.example/");

        final Map<String, String> params = authenticator().buildProperties();

        assertEquals("https://variable.example/sso/metadata", params.get("sp.entityid"));
        assertEquals("https://variable.example/sso/", params.get("sp.assertion_consumer_service.url"));
        // read by the plugin itself, so not passed to the library
        assertFalse(params.containsKey("sp.base.url"), params.toString());
    }

    @Test
    public void test_aChangedOptionRebuildsTheServiceProvider() {
        setUpLogin();
        final SamlAuthenticator authenticator = authenticator();
        final Object first = authenticator.getServiceProvider();
        assertSame(first, authenticator.getServiceProvider());

        option("saml.security.clock_drift", "30");

        assertEquals(30, authenticator.getServiceProvider().config().clockDriftSeconds());
    }

    @Test
    public void test_anEmptyOptionRequestsNoAuthnContext() {
        setUpLogin();
        option("saml.security.requested_authncontext", "");

        assertNull(authenticator().getServiceProvider().config().requestedAuthnContext(), "requestedAuthnContext");
    }

    @Test
    public void test_additionalCertificatesGivenByOptionAndVariable() {
        setUpLogin();
        option("saml.idp.x509certMulti.1", TestIdp.pem("other"));
        variable("FESS_SYSTEM_SAML_IDP_X509CERTMULTI_2", TestIdp.pem("sp"));

        assertEquals(3, authenticator().getServiceProvider().config().idpCertificates().size());
    }

    @Test
    public void test_aCertificateOfSystemPropertiesIsNotAddedAgainFromItsVariable() {
        ComponentUtil.getSystemProperties().setProperty("saml.idp.x509certMulti.next", "stored");
        variable("FESS_SYSTEM_SAML_IDP_X509CERTMULTI_NEXT", "variable");

        final Map<String, String> params = authenticator().buildProperties();

        assertEquals("stored", params.get("idp.x509certMulti.next"));
        assertFalse(params.containsKey("idp.x509certMulti.NEXT"), params.keySet().toString());
    }

    @Test
    public void test_anUnknownOptionIsRefusedLikeAnUnknownKey() {
        setUpLogin();
        option("saml.security.want_assertion_signed", "true");
        final SamlAuthenticator authenticator = authenticator();

        final SamlConfigException e = Assertions.assertThrows(SamlConfigException.class, authenticator::getServiceProvider);

        assertTrue(e.getMessage(), e.getMessage().contains("security.want_assertion_signed"));
    }

    @Test
    public void test_anUnknownVariableIsReportedOnceWithoutItsValue() {
        setUpLogin();
        variable("FESS_SYSTEM_SAML_SECURITY_WANT_ASSERTION_SIGNED", "secretvalue");
        variable("FESS_SYSTEM_SAML_DEFAULT_GROUPS", "staff");
        final SamlAuthenticator authenticator = authenticator();
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            authenticator.getServiceProvider();
            authenticator.getServiceProvider();

            final List<String> warnings = appender.warnings();
            assertEquals(1, warnings.size(), String.valueOf(warnings));
            assertTrue(warnings.get(0), warnings.get(0).endsWith("ignored: FESS_SYSTEM_SAML_SECURITY_WANT_ASSERTION_SIGNED"));
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_retiredKeysGivenOutsideSystemPropertiesAreIgnored() {
        setUpLogin();
        option("saml.security.digest_algorithm", "sha256");
        variable("FESS_SYSTEM_SAML_SP_CONTACT", "someone");
        final SamlAuthenticator authenticator = authenticator();
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            authenticator.getServiceProvider();

            final List<String> warnings = appender.warnings();
            assertEquals(1, warnings.size(), String.valueOf(warnings));
            assertTrue(warnings.get(0), warnings.get(0).contains("saml.security.digest_algorithm"));
            assertTrue(warnings.get(0), warnings.get(0).contains("saml.sp.contact"));
        } finally {
            appender.detach();
        }
    }
}
