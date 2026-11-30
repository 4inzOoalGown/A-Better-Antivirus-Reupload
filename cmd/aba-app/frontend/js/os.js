// The system the app runs on (Info().os: "windows", "darwin", "linux"), for
// the words and the paths the page shows. Everything else is the same page.
import { t } from './i18n.js';

export const host = { os: 'windows' };

export function setOS(os) {
  host.os = os === 'darwin' || os === 'linux' ? os : 'windows';
  document.body.dataset.os = host.os;
}

export const unix = () => host.os !== 'windows';

// What the machine is called: "PC" on Windows, "Mac" on a Mac, "computer" on Linux.
export const pcWord = () => host.os === 'darwin' ? 'Mac' : host.os === 'linux' ? 'computer' : 'PC';

// PC(text): text with "PC" said this system's way.
export const PC = t => host.os === 'windows' ? t : t.replace(/\bPC\b/g, pcWord());

// Examples and words that name the system's own places.
export const ex = {
  baitFile: () => host.os === 'darwin' ? '/Users/you/Desktop/bank logins.txt' : host.os === 'linux' ? '/home/you/Desktop/bank logins.txt' : 'C:\\Users\\you\\Desktop\\bank logins.txt',
  program: () => host.os === 'darwin' ? '/Applications/Backup.app/Contents/MacOS/Backup' : host.os === 'linux' ? '/opt/backup/backup-agent' : 'C:\\Program Files\\Backup\\backup.exe',
  programHint: () => t('ex.programHint'),
  recent: () => t('ex.recent'),
  watching: () => t('ex.watching'),
};
