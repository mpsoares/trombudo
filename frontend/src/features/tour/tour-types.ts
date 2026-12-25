/** One section of a page. `id` is the value of the `data-tour` attribute on the element that the step explains. */
export interface TourStep {
  id: string
  title: string
  /** What the section shows. */
  shows: string
  /** How to read it. */
  read: string
  /** What the reader can do there. Name the role when an action is not for everyone: every role reads the same text. */
  act: string
}

export interface Tour {
  /** What the page is for. Shown first, so a page whose data has not loaded still explains itself. */
  about: string
  /** In reading order, for every tab of the page. Only the sections on screen are shown. */
  steps: readonly TourStep[]
}
