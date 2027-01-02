import type { AdminSection } from '@/lib/router'
import type { Tour } from '@/features/tour/tour-types'
import { digestStep } from '../integrations/digest.tour.ts'

export const adminTours: Record<AdminSection, Tour> = {
  'ai-review': {
    about: 'Configure advisory pull request reviews and monitor provider usage.',
    steps: [
      {
        id: 'admin.ai-usage',
        title: 'Review usage',
        shows: 'This month’s token budget, estimated spend, cache hits and project totals.',
        read: 'The chart covers 30 days. Connection tests count toward the global cap.',
        act: 'Open a project to see its reviews. Check that prices are set before relying on spend.',
      },
      {
        id: 'admin.ai-provider',
        title: 'Provider',
        shows: 'Where the portal sends code and which model reviews it.',
        read: 'Both the provider and project must be enabled. Changing the address requires a new key or explicit removal.',
        act: 'Test with a short prompt before enabling reviews. Save the settings at the bottom.',
      },
      {
        id: 'admin.ai-privacy',
        title: 'Privacy and retention',
        shows: 'The most content any project may store, whether opt-in code context is allowed, and how long flagged content is kept.',
        read: 'Explanations and fixes can contain code. Code context sends bounded enclosing methods, class headers and security helpers to the provider without storing them in the portal.',
        act: 'Save metadata only before purging to prevent new storage. Both global and project toggles must be on for code context.',
      },
      {
        id: 'admin.ai-limits',
        title: 'Budgets and limits',
        shows: 'The monthly cap, diff and code context limits for each request, and optional pricing and guidance.',
        read: 'Limits reduce how much code and context are sent. The provider receives your guidance with each review.',
        act: 'Set both prices per million tokens to estimate future spend.',
      },
    ],
  },
  company: {
    about: 'Who your company is, entered once for the whole portal.',
    steps: [
      {
        id: 'admin.company',
        title: 'Company details',
        shows: 'The name of your company and how to reach it.',
        read: 'A new product under Compliance gets this name as its manufacturer. CycloneDX and SPDX 3 files name the company as their creator.',
        act: 'Enter the name and a contact e-mail or a website. Use a shared mailbox, because customers can see it.',
      },
    ],
  },
  access: {
    about: 'Who can sign in to the portal, and which pipelines can send scans. Only Admins can use the Admin Console.',
    steps: [
      {
        id: 'admin.users',
        title: 'User accounts',
        shows: 'The local accounts, with their role and last sign-in.',
        read: 'Dev can read and make requests. License Auditor also decides on licenses, AppSec Auditor on vulnerabilities, and Auditor on both. Admin can do everything.',
        act: 'Add a user, change a role, reset a password or disable an account. The last two end that person\'s sessions at once.',
      },
      {
        id: 'admin.keys',
        title: 'Pipeline API Keys',
        shows: 'All keys that pipelines use to send scans and to fetch policies.',
        read: 'A project key works for one project, a global key for all. Last Used and Expires show which keys need attention.',
        act: 'Create a key and copy it at once, because it is shown only then. Rotate active or expired keys in place, or revoke keys that nobody uses.',
      },
    ],
  },
  projects: {
    about: 'The setup of all projects in one place.',
    steps: [
      {
        id: 'admin.projects',
        title: 'Repositories',
        shows: 'Each project with its group, owner, branches and status, archived ones included.',
        read: 'Only scans of the default and protected branches change the findings of a project.',
        act: 'Add a project, manage product groups, or open the settings of a project.',
      },
      {
        id: 'admin.badges',
        title: 'Project README Badges',
        shows: 'The README badges of the project that you choose.',
        read: 'Anyone who has the badge address can see the figures, so treat it as a secret.',
        act: 'Choose a project to enable its badges, change the address or switch them off.',
      },
    ],
  },
  feeds: {
    about: 'Where the portal gets its knowledge about vulnerabilities and packages, and how fresh it is.',
    steps: [
      {
        id: 'admin.feed-sync',
        title: 'Vulnerability feeds',
        shows: 'The job that fetches new advisories, known exploited vulnerabilities (KEV) and attack chances (EPSS).',
        read: 'The last status should be successful and the last run recent. If not, new vulnerabilities can be missing everywhere in the portal.',
        act: 'Run it now after a failure, or open the run history to see what went wrong.',
      },
      {
        id: 'admin.package-health',
        title: 'Package Health',
        shows: 'The job that looks for deprecated, unlisted, abandoned and suspiciously named packages.',
        read: 'For information only: it creates no findings and has no effect on deadlines.',
        act: 'Switch it on or off, set after how many days without a release a package counts as abandoned, or run it now.',
      },
      {
        id: 'admin.package-scoring',
        title: 'Package Scoring',
        shows: 'The job that scores packages for security, activity, popularity and quality, and the public services it asks.',
        read: 'For information only: it creates no findings and has no effect on deadlines. The services receive the names and versions of packages.',
        act: 'Switch scoring or one of its sources off, or run it now.',
      },
      {
        id: 'admin.advisory-alerts',
        title: 'Continuous SBOM Alerts',
        shows: 'Which new vulnerabilities in stored packages raise an alert, and who gets an e-mail about them.',
        read: 'Alerts appear under Notifications. E-mails need a mail server and give numbers only, no names.',
        act: 'Choose the lowest severity, leave out vendor projects, or switch on e-mails.',
      },
      {
        id: 'admin.advisories',
        title: 'Advisory feeds',
        shows: 'How the portal signs in to GitHub, for advisory details, and to NVD, for severities.',
        read: 'Both work without a token or key too, but then allow fewer requests.',
        act: 'Save a GitHub token or an NVD key, test the access, or clear it. A saved value is never shown again.',
      },
      {
        id: 'admin.watchlist-rules',
        title: 'Watchlist rules',
        shows: 'The product keywords monitored across NVD, ENISA EUVD and KEV, optional local vendor/product/version-scope refinements, and each source\'s last success and error.',
        read: 'At most 50 rules can be enabled at a time. Only keywords are sent to NVD and ENISA; vendor, product, and version scope are evaluated locally.',
        act: 'Add, edit or delete rules, refine noise with vendor/product/version scope, choose which matches create work items, or run WatchlistSync now.',
      },
    ],
  },
  operations: {
    about: 'The work that the portal does in the background, and what went wrong with it.',
    steps: [
      {
        id: 'admin.counters',
        title: 'Status',
        shows: 'How many jobs are enabled, how many messages wait to be sent, and how many could not be sent.',
        read: 'Messages here are tickets, PR review comments and e-mail reminders. Dead letters should be zero.',
        act: 'If there are dead letters, look at the list at the bottom of the page.',
      },
      {
        id: 'admin.jobs',
        title: 'Background Jobs',
        shows: 'Each job with its schedule, last run and last error.',
        read: 'Disabled jobs do not run by themselves. Some jobs only run on their schedule.',
        act: 'Select Run now to start a job at once, also when its schedule is disabled.',
      },
      {
        id: 'admin.runs',
        title: 'Job Run History',
        shows: 'The latest runs, with what started them and how they ended.',
        read: 'Runs that had nothing to do are hidden at first.',
        act: 'Choose one job, show more runs, or show the empty ones too.',
      },
      {
        id: 'admin.dead-letters',
        title: 'Outbox Dead Letters',
        shows: 'Messages that failed too often, so the portal stopped trying.',
        read: 'The last error tells why, for example a token that has expired.',
        act: 'Solve the cause first, then select Retry.',
      },
    ],
  },
  integrations: {
    about: 'The state of the portal itself, and its connections to other systems.',
    steps: [
      {
        id: 'admin.diagnostics',
        title: 'System diagnostics',
        shows: 'Whether the portal and its database are healthy, the version, and the messages that wait.',
        read: 'All health probes should be healthy. The OTLP exporter sends technical measurements to a monitoring tool, if you have one.',
        act: 'Look here first when something in the portal does not work.',
      },
      {
        id: 'admin.provider',
        title: 'Tickets and pull request comments',
        shows: 'Which system receives tickets and AI review comments: Azure DevOps, GitHub or none.',
        read: 'Only the selected one receives anything. Tickets that exist keep their links after a change.',
        act: 'Set up a connection below, choose it here, and read the preview before you confirm.',
      },
      {
        id: 'admin.azure-devops',
        title: 'Azure DevOps Work Items',
        shows: 'The connection used to create tickets and post AI PR review comments, for all projects or for one.',
        read: 'Access tokens (PATs) are stored encrypted and never shown again. Leave a field empty to keep the current token, or supply a separate Code (Read & write) PAT for PR comments.',
        act: 'Enter the organization, project and token, and save. You can also let the portal create tickets by itself for serious findings.',
      },
      {
        id: 'admin.github',
        title: 'GitHub',
        shows: 'The GitHub App that the portal uses, whether it works, and the central repository.',
        read: 'The private key is stored encrypted and never shown again. The check only reads, it creates no issue or comment.',
        act: 'Enter the App ID, installation ID and key. Choose a central repository for watchlist advisories if you want one.',
      },
      {
        id: 'admin.github-projects',
        title: 'GitHub repositories of projects',
        shows: 'The repository of each project, where its issues go, and what happens automatically.',
        read: 'A project without a repository cannot receive issues or comments, unless its issues go to the central repository.',
        act: 'Edit a project to bind its repository. Everything automatic is off until you switch it on.',
      },
      {
        id: 'admin.email',
        title: 'E-mail contacts',
        shows: 'The people who get an e-mail when a vulnerability in your software becomes known to be exploited or a legal deadline is near, and whether e-mail works.',
        read: 'Every contact gets each of these e-mails. It names no vulnerability, package or product.',
        act: 'Add a person or a shared mailbox, and send a test to see whether it arrives.',
      },
      digestStep,
      {
        id: 'admin.audit',
        title: 'Audit Logs',
        shows: 'A link to the record of all changes.',
        read: 'Changes to users, keys, connections and jobs are all in there.',
        act: 'Open it to find out who changed something.',
      },
    ],
  },
}
