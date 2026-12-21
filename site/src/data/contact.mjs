const LOCAL_ATOM = /^[a-z0-9!#$%&'*+\/=?^_`{|}~-]+$/i;
const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export const DEFAULT_CONTACT_EMAIL = 'ahmedabdou1410@gmail.com';

export function contactDetails(value = '') {
  const configured = value !== '';
  const contactEmail = configured ? value : DEFAULT_CONTACT_EMAIL;
  const [local, domain, extra] = contactEmail.split('@');
  if (contactEmail !== contactEmail.trim() || contactEmail.length > 254 ||
      !domain || extra !== undefined || !DOMAIN.test(domain) ||
      local.length > 64 || !local.split('.').every((part) => LOCAL_ATOM.test(part))) {
    throw new Error('PUBLIC_CONTACT_EMAIL must be one bare email address with an ASCII local part and a dotted DNS domain.');
  }

  const subject = encodeURIComponent('O2 Router deployment inquiry');
  return { configured, contactEmail, mailtoHref: `mailto:${encodeURIComponent(local)}@${domain}?subject=${subject}` };
}
