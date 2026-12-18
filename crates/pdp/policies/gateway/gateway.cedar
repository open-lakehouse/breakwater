// The reference policies of the `Gateway` namespace (Gateway.cedarschema).
// The gateway's Envoy has already signed the user in; these decide what it
// may reach. A method is allowed when it, or `ALL`, is granted on the
// request's path or its host (`authz.grants` on `Gateway::Host` `uc.local`,
// or on `Gateway::Request` `uc.local/api/2.1/unity-catalog/catalogs`).
//
// Deployments add their own next to them, for example a path prefix only a
// group the gateway asserts may use:
//
//   @id("admin-api")
//   forbid (principal, action, resource)
//   when { resource has path && resource.path like "/admin/*" }
//   unless { context has groups && context.groups.contains("admins") };

@id("grant-ALL")
permit (principal, action, resource)
when { resource.inherited_privileges.contains("ALL") };

@id("grant-GET")
permit (principal, action == Gateway::Action::"GET", resource)
when { resource.inherited_privileges.contains("GET") };

@id("grant-HEAD")
permit (principal, action == Gateway::Action::"HEAD", resource)
when { resource.inherited_privileges.contains("HEAD") };

@id("grant-POST")
permit (principal, action == Gateway::Action::"POST", resource)
when { resource.inherited_privileges.contains("POST") };

@id("grant-PUT")
permit (principal, action == Gateway::Action::"PUT", resource)
when { resource.inherited_privileges.contains("PUT") };

@id("grant-PATCH")
permit (principal, action == Gateway::Action::"PATCH", resource)
when { resource.inherited_privileges.contains("PATCH") };

@id("grant-DELETE")
permit (principal, action == Gateway::Action::"DELETE", resource)
when { resource.inherited_privileges.contains("DELETE") };

@id("grant-OPTIONS")
permit (principal, action == Gateway::Action::"OPTIONS", resource)
when { resource.inherited_privileges.contains("OPTIONS") };
