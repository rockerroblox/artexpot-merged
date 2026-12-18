// API helpers.
import { AUDIENCES, ROUTES } from './config.js';
import { session } from './session.js';

export function audiencesFor(role) {
  return AUDIENCES[role] || AUDIENCES.guest;
}

export function loadAnnouncements(audience) {
  return fetch(`/api/v2/announcements?audience=${audience}`, {
    headers: { 'X-NS-Role': session.role || 'guest' },
  }).then((r) => (r.ok ? r.json() : { announcements: [] }));
}

export function loadStaff(resource) {
  const url = resource === 'customers' ? ROUTES.staffCustomers : ROUTES.staffPayouts;
  return fetch(url, { headers: { 'X-NS-Role': session.role || 'guest' } }).then((r) => r.json());
}
