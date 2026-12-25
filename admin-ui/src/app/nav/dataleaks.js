import { always, item } from './item.js'

/** Data leaks sits in Investigate. Hidden when the edition has no dlp module.
 * Route guard is ``soc_reader`` (see routes/dataleaks.jsx); rail stays edition-gated. */
export const dataleakItems = [item('/data-leaks', 'nav2.dataLeaks', 'Data leaks (DLP)', always, { module: 'dlp' })]
