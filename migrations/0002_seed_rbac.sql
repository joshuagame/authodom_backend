INSERT INTO roles (name, description, is_system)
VALUES ('admin', 'Authodom system administrator', true)
ON CONFLICT (name) DO UPDATE
SET description = EXCLUDED.description,
    is_system = EXCLUDED.is_system;

INSERT INTO permissions (code, description)
VALUES
    ('users:create', 'Create and provision users'),
    ('users:read', 'Read a single user'),
    ('users:readall', 'List and search users'),
    ('users:update', 'Update user profile data'),
    ('users:disable', 'Disable or enable users'),
    ('users:assign_role', 'Replace the role assigned to a user')
ON CONFLICT (code) DO UPDATE
SET description = EXCLUDED.description;

INSERT INTO role_permissions (role_id, permission_id)
SELECT roles.id, permissions.id
FROM roles
CROSS JOIN permissions
WHERE roles.name = 'admin'
  AND permissions.code IN (
      'users:create',
      'users:read',
      'users:readall',
      'users:update',
      'users:disable',
      'users:assign_role'
  )
ON CONFLICT (role_id, permission_id) DO NOTHING;
