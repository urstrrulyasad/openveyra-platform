# Shield adapter protection boundaries

Shield inspects every repeated HTTP request parameter in the OpenVeyra
management Servlet filter, not only the first value. The filter does not
retain request names or values in its bounded event history. This is the
management app's filter, not a global HTTP listener or protection against
all Java web frameworks.

In the opt-in JDBC adapter (`jdbc:openveyra:` or an explicitly wrapped
connection), SQL templates and direct SQL-taking methods are checked before
delegate calls. The driver preserves standard CallableStatement and
PreparedStatement APIs. It does not inspect or retain bound parameter values.
Protect mode rejects vendor-specific raw delegate unwrapping and returns
guarded connection/statement references from common JDBC accessors. Applications
that depend on vendor-specific unwrap must be compatibility tested before
enabling protect mode. Monitor mode retains normal vendor unwrap behavior.

These checks are deterministic heuristics, not a SQL parser or taint engine.
They do not replace parameter binding, least-privilege database roles,
validation, or framework-specific security controls. Applications that open
independent unwrapped connections, use native drivers, other data-access APIs,
or access the raw connection they originally passed to the wrapper are outside
this adapter's boundary. No blanket protection for arbitrary Java code is
claimed.
