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

import static org.codelibs.core.stream.StreamUtil.split;
import static org.codelibs.core.stream.StreamUtil.stream;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.codelibs.core.lang.StringUtil;
import org.codelibs.fess.app.web.base.login.FessCredential;
import org.codelibs.fess.entity.FessUser;
import org.codelibs.fess.helper.SystemHelper;
import org.codelibs.fess.mylasta.direction.FessConfig;
import org.codelibs.fess.util.ComponentUtil;
import org.codelibs.saml4j.LoginResult;
import org.lastaflute.web.login.credential.LoginCredential;

/**
 * Credential for SAML authentication.
 */
public class SamlCredential implements LoginCredential, FessCredential {

    /** The longest value a string form keeps; permission names reach 255 characters. */
    private static final int MAX_LOGGED_LENGTH = 512;

    private final Map<String, List<String>> attributes;

    private final String nameId;

    private final String nameIdFormat;

    private final String sessionIndex;

    private final String nameidNameQualifier;

    private final String nameidSPNameQualifier;

    private final long expiresAt;

    /**
     * Constructor of a login that has no end of its own.
     * @param login The accepted login.
     */
    public SamlCredential(final LoginResult.Authenticated login) {
        this(login, 0L);
    }

    /**
     * Constructor.
     * @param login The accepted login.
     * @param expiresAt When the login session must end, in epoch milliseconds, or 0 if it has no end of its own.
     */
    public SamlCredential(final LoginResult.Authenticated login, final long expiresAt) {
        this.expiresAt = expiresAt;
        attributes = login.attributes();
        nameId = login.nameId().value();
        nameIdFormat = login.nameId().format();
        sessionIndex = login.sessionIndex();
        nameidNameQualifier = login.nameId().nameQualifier();
        nameidSPNameQualifier = login.nameId().spNameQualifier();
    }

    @Override
    public String toString() {
        return "{" + safe(getUserId()) + "}";
    }

    /**
     * Makes a value the identity provider released safe to embed in a log message.
     *
     * @param value The value, which may be null.
     * @return The value without control characters, or null.
     */
    private static String safe(final String value) {
        return value == null ? null : SamlAuthenticator.sanitizeForLog(value, MAX_LOGGED_LENGTH);
    }

    private static String[] safe(final String[] values) {
        return values == null ? null : Arrays.stream(values).map(SamlCredential::safe).toArray(String[]::new);
    }

    @Override
    public String getUserId() {
        return nameId;
    }

    /**
     * Gets the SAML user.
     * @return The SAML user.
     */
    public SamlUser getUser() {
        return new SamlUser(nameId, sessionIndex, nameIdFormat, nameidNameQualifier, nameidSPNameQualifier, getDefaultGroupsAsArray(),
                getDefaultRolesAsArray(), expiresAt);
    }

    /**
     * Gets the name of the assertion attribute the groups come from.
     * @return The attribute name, {@code memberOf} unless another one is configured.
     */
    static String getGroupAttributeName() {
        return ComponentUtil.getFessConfig().getSystemProperty("saml.attribute.group.name", "memberOf");
    }

    /**
     * Gets the name of the assertion attribute the roles come from.
     * @return The attribute name, or null when none is configured.
     */
    static String getRoleAttributeName() {
        return ComponentUtil.getFessConfig().getSystemProperty("saml.attribute.role.name");
    }

    /**
     * Gets the default groups as an array.
     * @return The default groups as an array.
     */
    protected String[] getDefaultGroupsAsArray() {
        final List<String> list = new ArrayList<>();
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final String key = getGroupAttributeName();
        if (StringUtil.isNotBlank(key)) {
            final List<String> nameList = attributes.get(key);
            if (nameList != null) {
                list.addAll(nameList);
            }
        }
        final String value = fessConfig.getSystemProperty("saml.default.groups");
        if (StringUtil.isNotBlank(value)) {
            split(value, ",").of(stream -> stream.forEach(list::add));
        }
        return list.stream().filter(StringUtil::isNotBlank).map(String::trim).toArray(n -> new String[n]);
    }

    /**
     * Gets the default roles as an array.
     * @return The default roles as an array.
     */
    protected String[] getDefaultRolesAsArray() {
        final List<String> list = new ArrayList<>();
        final FessConfig fessConfig = ComponentUtil.getFessConfig();
        final String key = getRoleAttributeName();
        if (StringUtil.isNotBlank(key)) {
            final List<String> nameList = attributes.get(key);
            if (nameList != null) {
                list.addAll(nameList);
            }
        }
        final String value = fessConfig.getSystemProperty("saml.default.roles");
        if (StringUtil.isNotBlank(value)) {
            split(value, ",").of(stream -> stream.forEach(list::add));
        }
        return list.stream().filter(StringUtil::isNotBlank).map(String::trim).toArray(n -> new String[n]);
    }

    /**
     * Represents a SAML user.
     */
    public static class SamlUser implements FessUser {

        private static final long serialVersionUID = 1L;

        /**
         * The groups of the user.
         */
        protected String[] groups;

        /**
         * The roles of the user.
         */
        protected String[] roles;

        /**
         * The permissions of the user.
         *
         * <p>Lazily computed by {@link #getPermissions()} and never invalidated afterwards.
         * {@code volatile} because the enclosing {@link org.codelibs.fess.mylasta.action.FessUserBean}
         * is a session attribute read by every concurrent request of that session, while the array
         * is written on whichever thread calls {@code getPermissions()} first. That write is not
         * ordered by the session publication -- LastaFlute stores the bean before the login success
         * callback that warms this cache -- so without {@code volatile} a request already in flight
         * could observe the reference while the elements are still unwritten and see an incomplete
         * permission set. Two threads racing to compute it is harmless; they produce equal arrays.</p>
         */
        protected volatile String[] permissions;

        /**
         * The name ID of the user.
         */
        protected String nameId;

        /**
         * The session index of the user.
         */
        protected String sessionIndex;

        /**
         * The name ID format of the user.
         */
        protected String nameIdFormat;

        /**
         * The name ID name qualifier of the user.
         */
        protected String nameidNameQualifier;

        /**
         * The name ID SP name qualifier of the user.
         */
        protected String nameidSPNameQualifier;

        /**
         * When the login session must end, in epoch milliseconds; 0 if it has no end of its own.
         */
        protected long expiresAt;

        /**
         * Constructor of a user whose login has no end of its own.
         * @param nameId The name ID.
         * @param sessionIndex The session index.
         * @param nameIdFormat The name ID format.
         * @param nameidNameQualifier The name ID name qualifier.
         * @param nameidSPNameQualifier The name ID SP name qualifier.
         * @param groups The groups.
         * @param roles The roles.
         */
        public SamlUser(final String nameId, final String sessionIndex, final String nameIdFormat, final String nameidNameQualifier,
                final String nameidSPNameQualifier, final String[] groups, final String[] roles) {
            this(nameId, sessionIndex, nameIdFormat, nameidNameQualifier, nameidSPNameQualifier, groups, roles, 0L);
        }

        /**
         * Constructor.
         * @param nameId The name ID.
         * @param sessionIndex The session index.
         * @param nameIdFormat The name ID format.
         * @param nameidNameQualifier The name ID name qualifier.
         * @param nameidSPNameQualifier The name ID SP name qualifier.
         * @param groups The groups.
         * @param roles The roles.
         * @param expiresAt When the login session must end, in epoch milliseconds, or 0 if it has no end of its own.
         */
        public SamlUser(final String nameId, final String sessionIndex, final String nameIdFormat, final String nameidNameQualifier,
                final String nameidSPNameQualifier, final String[] groups, final String[] roles, final long expiresAt) {
            this.expiresAt = expiresAt;
            this.nameId = nameId;
            this.sessionIndex = sessionIndex;
            this.nameIdFormat = nameIdFormat;
            this.nameidNameQualifier = nameidNameQualifier;
            this.nameidSPNameQualifier = nameidSPNameQualifier;
            this.groups = groups;
            this.roles = roles;
        }

        @Override
        public String getName() {
            return nameId;
        }

        @Override
        public String[] getRoleNames() {
            return roles;
        }

        @Override
        public String[] getGroupNames() {
            return groups;
        }

        @Override
        public String[] getPermissions() {
            if (permissions == null) {
                final SystemHelper systemHelper = ComponentUtil.getSystemHelper();
                final Set<String> permissionSet = new HashSet<>();
                permissionSet.add(systemHelper.getSearchRoleByDirectoryUser(nameId));
                stream(groups).of(stream -> stream.forEach(s -> permissionSet.add(systemHelper.getSearchRoleByDirectoryGroup(s))));
                stream(roles).of(stream -> stream.forEach(s -> permissionSet.add(systemHelper.getSearchRoleByDirectoryRole(s))));
                permissions = permissionSet.toArray(new String[permissionSet.size()]);
            }
            return permissions;
        }

        /**
         * Gets when the login session must end.
         * @return The end of the session in epoch milliseconds, or 0 if it has no end of its own.
         */
        public long getExpiresAt() {
            return expiresAt;
        }

        /**
         * Tells whether the identity provider has ended the session this login came from
         * ({@code SessionNotOnOrAfter} of the assertion, with the clock drift the login was accepted with). Fess asks it
         * each time it looks up the logged-in user and ends the session when it is {@code true}.
         *
         * @return {@code true} if the session has ended.
         */
        public boolean isExpired() {
            return expiresAt > 0L && currentTimeMillis() >= expiresAt;
        }

        /**
         * Gets the current time.
         * @return The current time in epoch milliseconds.
         */
        protected long currentTimeMillis() {
            return System.currentTimeMillis();
        }

        /**
         * Gets the session index.
         * @return The session index.
         */
        public String getSessionIndex() {
            return sessionIndex;
        }

        /**
         * Gets the name ID format.
         * @return The name ID format.
         */
        public String getNameIdFormat() {
            return nameIdFormat;
        }

        /**
         * Gets the name ID name qualifier.
         * @return The name ID name qualifier.
         */
        public String getNameidNameQualifier() {
            return nameidNameQualifier;
        }

        /**
         * Gets the name ID SP name qualifier.
         * @return The name ID SP name qualifier.
         */
        public String getNameidSPNameQualifier() {
            return nameidSPNameQualifier;
        }

        @Override
        public String toString() {
            return "SamlUser [groups=" + Arrays.toString(safe(groups)) + ", roles=" + Arrays.toString(safe(roles)) + ", permissions="
                    + Arrays.toString(safe(permissions)) + ", nameId=" + safe(nameId) + ", sessionIndex=" + safe(sessionIndex)
                    + ", nameIdFormat=" + safe(nameIdFormat) + ", nameidNameQualifier=" + safe(nameidNameQualifier)
                    + ", nameidSPNameQualifier=" + safe(nameidSPNameQualifier) + ", expiresAt=" + expiresAt + "]";
        }

    }
}
