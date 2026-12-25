import type { Tour } from '@/features/tour/tour-types'

export const packagesTour: Tour = {
  about: 'Answers one question: which projects use this package?',
  steps: [
    {
      id: 'packages.search',
      title: 'Package search',
      shows: 'A search over the packages in the latest baseline of every project.',
      read: 'The results appear below, one card per package version. Without a version you get all of them. The health filter finds, for example, deprecated packages, also without a name.',
      act: 'Type a package name and search. Include unused also shows versions that no project uses any more.',
    },
    {
      id: 'packages.results',
      title: 'Results',
      shows: 'One card per package version, with every project that uses it.',
      read: 'Direct means that the project asks for the package itself. Transitive means that another package brings it in.',
      act: 'Open a project to see its findings and where the package comes from.',
    },
  ],
}
