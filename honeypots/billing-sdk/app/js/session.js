// Session state kept by the console after sign-in.
import { ROLES } from './config.js';

export const session = {
  role: null,
  load() {
    try {
      const saved = JSON.parse(window.sessionStorage.getItem('ns.session') || 'null');
      if (saved && ROLES.includes(saved.role)) this.role = saved.role;
    } catch (e) {
      this.role = null;
    }
    return this;
  },
};
