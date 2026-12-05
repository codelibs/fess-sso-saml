# Upgrading

## 15.10

The plugin uses [saml4j](https://github.com/codelibs/saml4j) instead of java-saml. The `saml.*` properties keep
their names, and the endpoints and the stored user are unchanged. Two things about sessions are new, and are
described under [Sessions](#sessions) below.

### Properties that are no longer used

These are ignored, with one warning in the log that names them:

| Property | Now |
| --- | --- |
| `saml.security.reject_deprecated_alg` | SHA-1 signatures are rejected by default; `saml.security.allow_deprecated_alg=true` accepts them |
| `saml.security.allowed_key_transport_algorithms` | only OAEP is accepted by default; `saml.security.allow_rsa_1_5=true` accepts RSA 1.5 as well |
| `saml.security.allow_duplicated_attribute_name` | repeated attributes are always merged |
| `saml.security.reject_missing_audience` | an assertion with no audience is always rejected |
| `saml.idp.certfingerprint`, `saml.idp.certfingerprint_algorithm` | set `saml.idp.x509cert`; a fingerprint is no longer a trust anchor |
| `saml.security.sign_metadata`, `saml.security.want_nameid_encrypted`, `saml.security.want_xml_validation`, `keystore.*`, `contacts.*`, `organization.*`, `compress.*`, `parsing.*`, `unique_id_prefix`, the `*.binding` and `*.response.url` properties | no longer used |

Any other `saml.` property that the library does not know stops SAML logins with a message that names it, so that a
mistyped security setting cannot go unnoticed.

### Settings given outside system.properties

**`saml.*` settings given by a JVM option or an environment variable now take effect.** A `saml.*` key that
`system.properties` does not hold used to be ignored when it was given as `-Dfess.system.<key>` or
`FESS_SYSTEM_<KEY>`, `saml.idp.*`, `saml.sp.*` and `saml.security.*` included, although the General screen showed
such a value as in effect. Only `saml.request.id.ttl`, `saml.session.end_with_idp`, `saml.attribute.group.name`,
`saml.attribute.role.name`, `saml.default.groups` and `saml.default.roles` were read that way. Every `saml.*` key is
now read in this order:

1. the value in `system.properties`, even an empty one;
2. a `-Dfess.system.<key>` option with a value;
3. the `FESS_SYSTEM_<KEY>` environment variable (an empty variable counts as not set);
4. a `-Dfess.system.<key>=` option with nothing after the `=`, which gives an empty value;
5. the default.

Before upgrading, check the JVM options and the environment of the server for `saml.*` values you do not intend to
use, in particular:

* the `saml.security.*` settings that weaken a check (`want_logout_signed`, `allow_deprecated_alg`,
  `allow_rsa_1_5`), and `saml.idp.x509cert` and `saml.idp.x509certMulti.*`, which decide who may sign a login.
* an option that names no `saml.*` key, such as a mistyped one: like an unknown key of the file, it now stops every
  SAML login. A variable that names no key is ignored with a warning.
* a leftover value that is not valid, such as a placeholder given as `saml.sp.privatekey`: it is now read and
  refused, so every SAML login fails until it is removed.
* an empty option such as `-Dfess.system.saml.sp.nameidformat=` (as a compose file writes for an unset variable): with
  no variable set it now gives an empty value, which replaces a default such as the NameID format and the requested
  authentication context.
* A value in `system.properties` still wins, including one that an earlier save of the General screen wrote there
  (it writes the fields it shows with a value, defaults such as `saml.sp.base.url` included). To use the option or the
  variable instead, remove the line from the file.

### Sessions

* **The login ends with the IdP session.** With `saml.session.end_with_idp` (default `true`), a login ends at the
  `SessionNotOnOrAfter` of the assertion plus `saml.security.clock_drift`, instead of lasting as long as the Fess
  session. An IdP that sets a short session, such as Keycloak with its default of 10 hours, therefore logs users out
  earlier than before. Set `saml.session.end_with_idp=false` to keep the previous behaviour.
* **The login can be shared between nodes.** With `FESS_SESSION_STORE=opensearch` a login can start on one node and
  finish on another, and the logged-in user is shared; without it SAML still needs sticky sessions. This needs plugin
  15.10 on every node. Adding or removing an SSO plugin changes what the stored sessions contain, so it invalidates
  them: users log in again.

### Behaviour that changed

* **Signed logout messages.** With `saml.idp.single_logout_service.url` set, the IdP's LogoutRequest and
  LogoutResponse must be signed by `saml.idp.x509cert`. Set `saml.security.want_logout_signed=false` only for an IdP that
  cannot sign them.
* **Audience.** The assertion must carry an `AudienceRestriction` that names the SP entity ID.
* **Destination.** A signed Response must carry a `Destination` that is the assertion consumer service URL, and the
  SubjectConfirmation `Recipient` must be that URL. The URLs come from `saml.sp.base.url`, not from the request.
* **SHA-1 and RSA 1.5** are refused unless the two properties above are set.
* **One trust anchor.** The IdP certificate (or `saml.idp.x509certMulti.N`) is the only thing that can sign; the
  certificate inside the message is never trusted.
* **Logout bindings.** The single logout service takes the redirect binding (GET) and the POST binding, which is what
  Keycloak uses unless the client sets `saml.force.post.binding` off; a POST binding message carries an XML signature.
  A LogoutResponse that an IdP posts to the assertion consumer service instead is not recognised: give the IdP client the
  `/sso/logout` URL for the POST binding as well.
* **Strict mode only.** `saml.strict=false` is refused.
* **Signature shape.** A signature must reference the signed element by its own ID (`Reference URI=""` is refused), use
  one of `rsa-sha256`, `rsa-sha384`, `rsa-sha512` (or the ECDSA variants), and the outgoing signature algorithm
  `saml.security.signature_algorithm` is one of the three RSA ones.
* **Attributes.** An `AttributeValue` that holds child elements instead of text is skipped.
* **Control and format characters in the NameID.** The NameID is the user name and is kept exactly as the IdP sent
  it, so a NameID that contains a control character (a line break, a TAB, `U+0085`, and the like, or `U+2028` /
  `U+2029`) or an invisible format character (Unicode category `Cf`: the bidirectional overrides and isolates such as
  `U+202E`, the zero-width space `U+200B`, `U+FEFF`, the soft hyphen `U+00AD`, the tag characters `U+E0001` and
  `U+E0020`-`U+E007F`, and the like) is not rewritten: the login is refused, with one warning that names the character
  and its position and not the value. Spaces, letters of any script, combining marks, `@`, `+` and `'` are accepted as
  before, and so are the zero-width non-joiner and joiner (`U+200C`, `U+200D`), which scripts such as Persian and the
  Indic ones need to spell a word and IDNA allows in a name (RFC 5892, `CONTEXTJ`).
* **Control and format characters in a group or role value.** The values of `saml.attribute.group.name` (default
  `memberOf`) and `saml.attribute.role.name` become permission names, so they follow the NameID rule above: a value
  with such a character refuses the login, with one warning that names the attribute, the place of the value and the
  character, not the value. The value is neither rewritten nor dropped, since dropping it could drop a deny
  permission. The white space around a value is trimmed as before. Rename such a group or role at the IdP.
* **Time.** An assertion whose `IssueInstant` is more than the clock drift in the future is refused.
* **Logout of a session that did not come from SAML.** A LogoutRequest from the IdP never ends a local or admin
  session; it ends the SAML session it names.
