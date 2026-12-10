import type { Breadcrumb, BreadcrumbFile } from '@/lib/api';

/** Files of a freshly created breadcrumb (falls back to the single content). */
export function breadcrumbFiles(crumb: Breadcrumb): BreadcrumbFile[] {
  if (crumb.files && crumb.files.length > 0) return crumb.files;
  if (crumb.content !== undefined) {
    return [{ filename: crumb.filename || `${crumb.type}.txt`, content: crumb.content }];
  }
  return [];
}
