INSERT INTO permissions (code, description)
VALUES ('roles:readall', 'List and inspect roles')
ON CONFLICT (code) DO UPDATE
SET description = EXCLUDED.description;

INSERT INTO role_permissions (role_id, permission_id)
SELECT roles.id, permissions.id
FROM roles
CROSS JOIN permissions
WHERE roles.name = 'admin'
  AND permissions.code = 'roles:readall'
ON CONFLICT (role_id, permission_id) DO NOTHING;
