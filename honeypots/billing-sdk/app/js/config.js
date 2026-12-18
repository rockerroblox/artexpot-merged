// Console configuration: roles, announcement audiences and API routes.
export const ROLES = ['guest', 'customer', 'partner', 'staff', 'finance'];

export const AUDIENCES = {
  guest: ['public'],
  customer: ['public', 'customer'],
  partner: ['public', 'customer', 'partner'],
  staff: ['public', 'customer', 'partner', 'staff'],
  finance: ['public', 'customer', 'partner', 'staff', 'finance'],
};

export const ROUTES = {
  login: '/api/v2/auth/login',
  me: '/api/v2/me',
  announcements: '/api/v2/announcements',
  staffPayouts: '/api/v2/staff/payouts',
  staffCustomers: '/api/v2/staff/customers',
};
