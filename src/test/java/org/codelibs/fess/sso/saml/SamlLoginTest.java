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

import java.util.List;
import java.util.Set;

import org.apache.logging.log4j.Level;
import org.codelibs.core.misc.DynamicProperties;
import org.codelibs.fess.sso.saml.SamlCredential.SamlUser;
import org.codelibs.fess.unit.LogCapturingAppender;
import org.codelibs.fess.util.ComponentUtil;
import org.dbflute.utflute.mocklet.MockletHttpServletRequest;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.lastaflute.web.login.credential.LoginCredential;

/**
 * The login from end to end: the authenticator starts it, the identity provider of {@link TestIdp} answers with a
 * signed (and sometimes encrypted) response, and the authenticator reads the user out of it.
 */
public class SamlLoginTest extends SamlTestCase {

    /** Starts a login and posts the response that answers it. */
    private LoginCredential login(final SamlAuthenticator authenticator, final MockletHttpServletRequest request,
            final java.util.function.Consumer<TestIdp.ResponseSpec> tweak) {
        final String requestId = startLogin(authenticator, request);
        post(request, signedResponse(requestId, tweak));
        return authenticator.getLoginCredential();
    }

    private static SamlUser userOf(final LoginCredential credential) {
        Assertions.assertInstanceOf(SamlCredential.class, credential);
        return ((SamlCredential) credential).getUser();
    }

    @Test
    public void test_postWithAValidResponseLogsTheUserIn() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final MockletHttpServletRequest request = getMockRequest();
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            final String requestId = startLogin(authenticator, request);
            post(request, signedResponse(requestId, null));

            final LoginCredential credential = authenticator.getLoginCredential();

            assertTrue(String.valueOf(credential), credential instanceof SamlCredential);
            assertEquals(USER, ((SamlCredential) credential).getUserId());
            final SamlUser user = ((SamlCredential) credential).getUser();
            assertEquals(USER, user.getName());
            assertEquals("_session1", user.getSessionIndex());
            assertEquals("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", user.getNameIdFormat());
            // memberOf is the attribute the groups come from unless another one is named
            Assertions.assertArrayEquals(new String[] { "staff", "dev" }, user.getGroupNames());
            Assertions.assertArrayEquals(new String[0], user.getRoleNames());
            // the ID is consumed: the same response cannot log in again
            assertTrue(String.valueOf(pendingRequestIds(request.getSession(false))),
                    pendingRequestIds(request.getSession(false)).isEmpty());
            assertTrue(String.valueOf(appender.warnings()), appender.warnings().isEmpty());
        } finally {
            appender.detach();
        }
    }

    /** Logs in with the given NameID and checks that the login is refused for the control character named by code. */
    private void assertNameIdRefused(final String nameId, final String code) throws Exception {
        assertNameIdRefused(nameId, "control", code);
    }

    /** Logs in with the given NameID and checks that the login is refused for the character of the kind named by code. */
    private void assertNameIdRefused(final String nameId, final String kind, final String code) throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final MockletHttpServletRequest request = getMockRequest();
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            assertNull(login(authenticator, request, spec -> spec.nameId = nameId));

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            final String warning = appender.warnings().get(0);
            assertTrue(warning,
                    warning.startsWith("Authentication failed: the NameID contains the " + kind + " character " + code + " at"));
            // the reason is named, the value is not repeated, and nothing in the line can break it or hide in it
            assertTrue(warning, !warning.contains("example.com"));
            assertTrue(warning, !warning.matches("(?s).*[\\p{Cc}\\p{Cf}\\u2028\\u2029].*"));
            appender.eventsAt(Level.WARN).forEach(e -> assertNull(e.getThrown(), String.valueOf(e.getThrown())));
            // like any other refused response, it leaves the login waiting
            assertEquals(1, pendingRequestIds(request.getSession(false)).size());
        } finally {
            appender.detach();
        }
    }

    /** Logs in with the given NameID and checks that it becomes the user name exactly, without a warning. */
    private void assertNameIdKept(final String nameId) throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            final LoginCredential credential = login(authenticator, getMockRequest(), spec -> spec.nameId = nameId);

            assertEquals(nameId, userOf(credential).getName());
            assertTrue(String.valueOf(appender.warnings()), appender.warnings().isEmpty());
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_aNameIdWithANewLineIsRefused() throws Exception {
        assertNameIdRefused("ali\nce@example.com", "U+000A");
    }

    @Test
    public void test_aNameIdWithATrailingNewLineIsRefused() throws Exception {
        assertNameIdRefused("alice@example.com\n", "U+000A");
    }

    @Test
    public void test_aNameIdWithATabIsRefused() throws Exception {
        assertNameIdRefused("ali\tce@example.com", "U+0009");
    }

    @Test
    public void test_aNameIdWithACarriageReturnIsRefused() throws Exception {
        assertNameIdRefused("ali\rce@example.com", "U+000D");
    }

    @Test
    public void test_aNameIdWithANextLineCharacterIsRefused() throws Exception {
        assertNameIdRefused("ali\u0085ce@example.com", "U+0085");
    }

    @Test
    public void test_aNameIdWithALineSeparatorIsRefused() throws Exception {
        assertNameIdRefused("ali\u2028ce@example.com", "U+2028");
    }

    @Test
    public void test_aNameIdWithAParagraphSeparatorIsRefused() throws Exception {
        assertNameIdRefused("ali\u2029ce@example.com", "U+2029");
    }

    @Test
    public void test_aNameIdWithARightToLeftOverrideIsRefused() throws Exception {
        assertNameIdRefused("alice\u202Emoc.elpmaxe@example.com", "format", "U+202E");
    }

    @Test
    public void test_aNameIdWithAZeroWidthSpaceIsRefused() throws Exception {
        assertNameIdRefused("ali\u200Bce@example.com", "format", "U+200B");
    }

    @Test
    public void test_aNameIdWithAByteOrderMarkIsRefused() throws Exception {
        assertNameIdRefused("\uFEFFalice@example.com", "format", "U+FEFF");
    }

    @Test
    public void test_aNameIdWithATagCharacterIsRefused() throws Exception {
        // U+E0041 is outside the BMP, so it arrives as a surrogate pair and is still judged as one character
        assertNameIdRefused("alice\uDB40\uDC41@example.com", "format", "U+E0041");
    }

    @Test
    public void test_aNameIdWithSpacesAndPunctuationIsKeptExactly() throws Exception {
        assertNameIdKept("first last@example.com");
    }

    @Test
    public void test_aNameIdWithAnApostropheAndAPlusIsKeptExactly() throws Exception {
        assertNameIdKept("o'brien+tag@example.com");
    }

    @Test
    public void test_aNameIdWithLettersOfOtherScriptsIsKeptExactly() throws Exception {
        assertNameIdKept("Zo\u00eb \u5c71\u7530 \u592a\u90ce");
    }

    @Test
    public void test_aNameIdWithANoBreakSpaceAndASupplementaryCharacterIsKeptExactly() throws Exception {
        assertNameIdKept("a\u00a0b\uD83D\uDE00@example.com");
    }

    @Test
    public void test_aJapaneseNameIdIsKeptExactly() throws Exception {
        assertNameIdKept("\u30e6\u30fc\u30b6\u30fc@example.jp");
    }

    @Test
    public void test_aNameIdWithAnAccentedLetterIsKeptExactly() throws Exception {
        assertNameIdKept("jos\u00e9@example.com");
    }

    @Test
    public void test_aNameIdWithAZeroWidthNonJoinerIsKeptExactly() throws Exception {
        // U+200C is part of the spelling of words in scripts such as Persian
        assertNameIdKept("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645@example.com");
    }

    @Test
    public void test_aNameIdWithAZeroWidthJoinerIsKeptExactly() throws Exception {
        // U+200D asks for the half form of a Devanagari conjunct
        assertNameIdKept("\u0915\u094d\u200d\u0937@example.com");
    }

    @Test
    public void test_aNameIdWithACombiningMarkIsKeptExactly() throws Exception {
        // e followed by U+0301 COMBINING ACUTE ACCENT is a mark (Mn), not a format character
        assertNameIdKept("jose\u0301@example.com");
    }

    /**
     * Logs in with the given groups and roles and checks that the login is refused, naming the value by its place and
     * the character by its code, never repeating the value.
     */
    private void assertAttributeValueRefused(final List<String> groups, final List<String> roles, final String expected) throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        ComponentUtil.getSystemProperties().setProperty("saml.attribute.role.name", "roles");
        final MockletHttpServletRequest request = getMockRequest();
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            assertNull(login(authenticator, request, spec -> {
                spec.attributes.put("memberOf", groups);
                spec.attributes.put("roles", roles);
            }));

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            final String warning = appender.warnings().get(0);
            assertTrue(warning, warning.startsWith("Authentication failed: " + expected + ". "));
            assertTrue(warning, !warning.contains("secret"));
            assertTrue(warning, !warning.matches("(?s).*[\\p{Cc}\\p{Cf}\\u2028\\u2029].*"));
            // like any other refused response, it leaves the login waiting
            assertEquals(1, pendingRequestIds(request.getSession(false)).size());
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_aGroupWithARightToLeftOverrideIsRefused() throws Exception {
        assertAttributeValueRefused(List.of("staff", "secret\u202Enimda"), List.of("r1"),
                "the value 2 of 2 of the attribute memberOf contains the format character U+202E at position 6 of 12");
    }

    @Test
    public void test_aRoleWithANewLineInsideIsRefused() throws Exception {
        assertAttributeValueRefused(List.of("staff"), List.of("r1", "secret\nadmin"),
                "the value 2 of 2 of the attribute roles contains the control character U+000A at position 6 of 12");
    }

    @Test
    public void test_aRoleWithAZeroWidthSpaceIsRefused() throws Exception {
        assertAttributeValueRefused(List.of("staff"), List.of("ad\u200Bmin-secret"),
                "the value 1 of 1 of the attribute roles contains the format character U+200B at position 2 of 13");
    }

    @Test
    public void test_aGroupWithANextLineCharacterIsRefused() throws Exception {
        assertAttributeValueRefused(List.of("secret\u0085"), List.of(),
                "the value 1 of 1 of the attribute memberOf contains the control character U+0085 at position 6 of 7");
    }

    @Test
    public void test_groupAndRoleValuesThatANameMayContainAreKept() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        ComponentUtil.getSystemProperties().setProperty("saml.attribute.role.name", "roles");
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            final List<String> groups = List.of("x\\finance", "Zo\u00eb \u5c71\u7530", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
                    "\u0915\u094d\u200d\u0937", "a\u00a0b\uD83D\uDE00");
            final LoginCredential credential = login(authenticator, getMockRequest(), spec -> {
                spec.attributes.put("memberOf", groups);
                // the XML white space around a value is trimmed as before, and a value of white space alone is ignored
                spec.attributes.put("roles", List.of("\n  r1\n", "\tr2 ", "\r\n"));
            });

            final SamlUser user = userOf(credential);
            Assertions.assertArrayEquals(groups.toArray(new String[0]), user.getGroupNames());
            Assertions.assertArrayEquals(new String[] { "r1", "r2" }, user.getRoleNames());
            assertTrue(String.valueOf(appender.warnings()), appender.warnings().isEmpty());
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_anAttributeThatIsNeitherTheGroupsNorTheRolesIsNotJudged() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        // no role attribute is configured, so "roles" is not read at all
        final LoginCredential credential = login(authenticator, getMockRequest(), spec -> {
            spec.attributes.put("roles", List.of("a\u202Eb"));
            spec.attributes.put("displayName", List.of("a\u200Bb"));
        });

        final SamlUser user = userOf(credential);
        Assertions.assertArrayEquals(new String[] { "staff", "dev" }, user.getGroupNames());
        Assertions.assertArrayEquals(new String[0], user.getRoleNames());
    }

    @Test
    public void test_groupsAndRolesComeFromTheConfiguredAttributes() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        systemProperties.setProperty("saml.attribute.group.name", "groups");
        systemProperties.setProperty("saml.attribute.role.name", "roles");
        systemProperties.setProperty("saml.default.groups", "user");
        systemProperties.setProperty("saml.default.roles", "viewer, ");

        final LoginCredential credential = login(authenticator, getMockRequest(), spec -> {
            spec.attributes.clear();
            spec.attributes.put("groups", List.of("g1", "g2"));
            spec.attributes.put("roles", List.of("r1"));
            spec.attributes.put("memberOf", List.of("not-a-group-here"));
        });

        final SamlUser user = userOf(credential);
        Assertions.assertArrayEquals(new String[] { "g1", "g2", "user" }, user.getGroupNames());
        Assertions.assertArrayEquals(new String[] { "r1", "viewer" }, user.getRoleNames());
    }

    @Test
    public void test_groupsAndRolesFallBackToTheDefaultsWithoutAttributes() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        systemProperties.setProperty("saml.default.groups", "user");
        systemProperties.setProperty("saml.default.roles", "viewer");

        // the IdP releases no attributes at all
        final LoginCredential credential = login(authenticator, getMockRequest(), spec -> spec.attributes.clear());

        final SamlUser user = userOf(credential);
        Assertions.assertArrayEquals(new String[] { "user" }, user.getGroupNames());
        Assertions.assertArrayEquals(new String[] { "viewer" }, user.getRoleNames());
    }

    @Test
    public void test_anEncryptedAssertionLogsTheUserIn() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        systemProperties.setProperty("saml.sp.x509cert", TestIdp.pem("sp"));
        systemProperties.setProperty("saml.sp.privatekey", TestIdp.keyPem("sp"));
        systemProperties.setProperty("saml.security.want_assertions_encrypted", "true");

        final LoginCredential credential = login(authenticator, getMockRequest(), spec -> spec.encryption = "gcm");

        assertEquals(USER, ((SamlCredential) credential).getUserId());
        Assertions.assertArrayEquals(new String[] { "staff", "dev" }, userOf(credential).getGroupNames());
    }

    @Test
    public void test_aPlainAssertionIsRefusedWhenEncryptionIsRequired() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final DynamicProperties systemProperties = ComponentUtil.getSystemProperties();
        systemProperties.setProperty("saml.sp.privatekey", TestIdp.keyPem("sp"));
        systemProperties.setProperty("saml.security.want_assertions_encrypted", "true");
        final MockletHttpServletRequest request = getMockRequest();
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            assertNull(login(authenticator, request, null));

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).startsWith("Authentication failed: UNSUPPORTED - "));
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_anUnsignedResponseIsRefused() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final MockletHttpServletRequest request = getMockRequest();
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            final LoginCredential credential = login(authenticator, request, spec -> {
                spec.signResponse = false;
                spec.signAssertion = false;
            });

            assertNull(credential);
            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).startsWith("Authentication failed: NOT_SIGNED - "));
            // the login is still waiting for a response that is signed
            assertEquals(1, pendingRequestIds(request.getSession(false)).size());
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_aResponseForAnUnknownRequestIsRefusedWithoutAStackTrace() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final MockletHttpServletRequest request = getMockRequest();
        final String requestId = startLogin(authenticator, request);
        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            // an IdP-initiated response, or one meant for a login of another session
            post(request, signedResponse("_started_elsewhere", null));

            assertNull(authenticator.getLoginCredential());

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).contains("WRONG_IN_RESPONSE_TO"));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).contains("(1 pending AuthnRequest ID(s) in the session)"));
            appender.eventsAt(Level.WARN).forEach(e -> assertNull(e.getThrown(), String.valueOf(e.getThrown())));
            // and the login that is in flight is not burnt by it
            Assertions.assertEquals(Set.of(requestId), pendingRequestIds(request.getSession(false)));
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_theSameResponseCannotLogInTwice() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final MockletHttpServletRequest request = getMockRequest();
        final String requestId = startLogin(authenticator, request);
        final String response = signedResponse(requestId, null);
        post(request, response);
        assertNotNull(authenticator.getLoginCredential(), "the first POST logs in");

        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            // the browser posts the same form again
            post(request, response);

            assertNull(authenticator.getLoginCredential());

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).contains("no matching AuthnRequest ID"));
            appender.eventsAt(Level.WARN).forEach(e -> assertNull(e.getThrown(), String.valueOf(e.getThrown())));
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_aReplayedAssertionIsRefusedEvenWhenItsRequestIdIsPendingAgain() throws Exception {
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final MockletHttpServletRequest request = getMockRequest();
        final String requestId = startLogin(authenticator, request);
        final String response = signedResponse(requestId, null);
        post(request, response);
        assertNotNull(authenticator.getLoginCredential(), "the first POST logs in");
        // another node, or a stale copy of the session, still holds the ID
        addPendingRequestId(request.getSession(false), requestId);

        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            assertNull(authenticator.getLoginCredential());

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).startsWith("Authentication failed: REPLAYED - "));
            appender.eventsAt(Level.WARN).forEach(e -> assertNull(e.getThrown(), String.valueOf(e.getThrown())));
        } finally {
            appender.detach();
        }
    }

    @Test
    public void test_theReplayCacheSurvivesAChangeOfTheSettings() throws Exception {
        // The service provider is rebuilt whenever an administrator saves a SAML setting. The
        // replay cache is the one thing that must not be rebuilt with it, or an assertion already
        // seen could be used again at the moment a setting is saved.
        final SamlAuthenticator authenticator = createAuthenticatorWithControlledClock();
        setUpLogin();
        final MockletHttpServletRequest request = getMockRequest();
        final String requestId = startLogin(authenticator, request);
        post(request, signedResponse(requestId, null));
        final org.codelibs.saml4j.ServiceProvider before = authenticator.getServiceProvider();
        assertNotNull(authenticator.getLoginCredential(), "the first POST logs in");

        ComponentUtil.getSystemProperties().setProperty("saml.security.clock_drift", "121");
        Assertions.assertNotSame(before, authenticator.getServiceProvider());
        addPendingRequestId(request.getSession(false), requestId);

        final LogCapturingAppender appender = LogCapturingAppender.attach(SamlAuthenticator.class);
        try {
            assertNull(authenticator.getLoginCredential());

            assertEquals(1, appender.warnings().size(), String.valueOf(appender.warnings()));
            assertTrue(appender.warnings().get(0), appender.warnings().get(0).startsWith("Authentication failed: REPLAYED - "));
        } finally {
            appender.detach();
        }
    }
}
