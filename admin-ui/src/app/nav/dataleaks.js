import { always, item } from './item.js'

/** Data leaks sits in Investigate. Hidden when the edition has no dlp module. */
export const dataleakItems = [item('/data-leaks', 'nav2.dataLeaks', 'Data leaks', always, { module: 'dlp' })]
