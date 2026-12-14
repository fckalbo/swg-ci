import { Navigate, Route } from 'react-router-dom'
import { RequireRole } from '@/app/RequireRole.jsx'
import { lazyPage } from './lazy.jsx'
import LegacyPeopleRedirect from '@/features/people/lib/LegacyPeopleRedirect.jsx'

const DirectoryPage = lazyPage(() => import('@/features/people/directory/DirectoryPage.jsx'))
const GroupsPage = lazyPage(() => import('@/features/people/groups/GroupsPage.jsx'))
const AdminsPage = lazyPage(() => import('@/features/people/admins/AdminsPage.jsx'))

export const peopleRoutes = (
  <>
    <Route path="/identity" element={<LegacyPeopleRedirect />} />
    <Route path="/identity/ldap" element={<LegacyPeopleRedirect />} />
    <Route path="/identity/directory-users" element={<LegacyPeopleRedirect />} />
    <Route path="/access/directory" element={<LegacyPeopleRedirect />} />
    <Route path="/access/groups" element={<LegacyPeopleRedirect />} />
    <Route path="/administration/users" element={<LegacyPeopleRedirect />} />
    <Route path="/admin" element={<LegacyPeopleRedirect />} />

    <Route element={<RequireRole need="identity_hub" />}>
      <Route path="/directory" element={<DirectoryPage />} />
    </Route>
    <Route element={<RequireRole need="admin" />}>
      <Route path="/groups" element={<GroupsPage />} />
      <Route path="/admins" element={<AdminsPage />} />
    </Route>
  </>
)
