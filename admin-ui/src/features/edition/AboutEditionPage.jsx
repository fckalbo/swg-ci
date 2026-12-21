import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { StandardPage } from '@/components/ksar/StandardPage.jsx'
import { State } from '@/components/ksar/State.jsx'
import { useEdition } from '@/app/EditionContext.jsx'
import { useConsoleW8 } from '@/app/consoleW8.js'
import { COMMUNITY_ADDS, dlpKeepsEvidence, modulesOn } from '@/app/editionModules.js'
import { api } from '@/shared/lib/api.js'

/** About this edition: version, name, seats, modules that are on, and (on Lite) what Community adds. */
export default function AboutEditionPage() {
  const { t } = useTranslation(['translation', 'overview', 'ai'])
  const { ready, data, isError } = useEdition()
  const consoleW8 = useConsoleW8()
  const [about, setAbout] = useState(null)
  const [aboutError, setAboutError] = useState(false)

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const { data: body } = await api.get('/admin/about')
        if (!cancelled) setAbout(body)
      } catch {
        if (!cancelled) setAboutError(true)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [])

  if (!ready && !about) {
    return (
      <StandardPage title={t('edition.aboutTitle')}>
        <State kind="skeleton" />
      </StandardPage>
    )
  }
  if (!data && !about) {
    return (
      <StandardPage title={t('edition.aboutTitle')}>
        <State kind={isError || aboutError ? 'error' : 'empty'} title={t('edition.unavailableTitle')}>
          {t('edition.unavailableDetail')}
        </State>
      </StandardPage>
    )
  }

  const edition = about?.edition || data?.edition
  const name =
    about?.pack ||
    data?.name ||
    (edition === 'lite' ? 'Amastan Lite' : edition === 'community' ? 'Amastan Community' : edition)
  const on = about?.modules_on?.length ? about.modules_on : modulesOn(data?.modules)
  const maxUsers = Number(about?.max_users ?? data?.max_users)
  const userLimit = Number.isFinite(maxUsers) && maxUsers > 0 ? String(maxUsers) : t('edition.noLimitShown')
  const named = about?.seats?.named
  const proxy = about?.seats?.proxy_sources_30d
  const moduleLabel = (id) =>
    id === 'ai_guard'
      ? t('ai:module.ai_guard', { defaultValue: 'AI guard' })
      : t(`edition.module.${id}`, id)

  return (
    <StandardPage title={t('edition.aboutTitle')} subtitle={t('edition.aboutSubtitle')}>
      <section className="rounded-lg border border-seam bg-panel p-4">
        <dl className="grid gap-3 text-sm sm:grid-cols-[12rem_minmax(0,1fr)]">
          {about?.version ? (
            <>
              <dt className="text-ink-slate">{t('overview:about.versionLabel')}</dt>
              <dd className="font-semibold text-ink" data-testid="edition-version">
                {about.version}
              </dd>
            </>
          ) : null}
          <dt className="text-ink-slate">{t('edition.nameLabel')}</dt>
          <dd className="font-semibold text-ink" data-testid="edition-name">
            {name}
          </dd>
          <dt className="text-ink-slate">{t('edition.userLimitLabel')}</dt>
          <dd className="text-ink tabular-nums" data-testid="edition-max-users">
            {userLimit}
          </dd>
          {/* W8 console switch (SWG_CONSOLE_W8): off unless the appliance turns it on; not known reads as off. */}
          <dt className="text-ink-slate">{t('edition.consoleW8Label')}</dt>
          <dd className="text-ink" data-testid="edition-console-w8">
            {consoleW8.on ? t('edition.consoleW8On') : t('edition.consoleW8Off')}
          </dd>
          {named ? (
            <>
              <dt className="text-ink-slate">{t('overview:about.namedSeatsLabel')}</dt>
              <dd className="text-ink tabular-nums" data-testid="edition-named-seats">
                {named.active}/{named.max}
              </dd>
            </>
          ) : null}
          {proxy && !(proxy.unavailable || proxy.status === 'unavailable' || proxy.active == null) ? (
            <>
              <dt className="text-ink-slate">{t('overview:about.proxySourcesLabel')}</dt>
              <dd className="text-ink tabular-nums" data-testid="edition-proxy-sources">
                {proxy.active}/{proxy.max}
                {Array.isArray(proxy.warnings) && proxy.warnings.length
                  ? ` · ${t('overview:about.proxySourcesWarn')}`
                  : ''}
              </dd>
            </>
          ) : proxy ? (
            <>
              <dt className="text-ink-slate">{t('overview:about.proxySourcesLabel')}</dt>
              <dd className="text-ink" data-testid="edition-proxy-sources-unavailable">
                {t('overview:about.proxySourcesUnavailable', {
                  defaultValue: 'Unavailable — activity count could not be read',
                })}
              </dd>
            </>
          ) : null}
          {about?.licence?.plain ? (
            <>
              <dt className="text-ink-slate">{t('overview:about.licenceLabel')}</dt>
              <dd className="text-ink" data-testid="edition-licence-plain">
                {about.licence.plain}
              </dd>
            </>
          ) : null}
        </dl>
      </section>

      <section className="rounded-lg border border-seam bg-panel p-4">
        <h2 className="mb-2 text-base font-semibold text-ink">{t('edition.modulesOnTitle')}</h2>
        <ul className="list-disc ps-5 text-sm text-ink" data-testid="edition-modules-on">
          {on.map((id) => (
            <li key={id}>
              {moduleLabel(id)}
              {id === 'dlp' && !dlpKeepsEvidence(data) ? (
                <span className="block text-ink-slate" data-testid="dlp-detect-only">
                  {t('edition.dlpDetectOnly')}
                </span>
              ) : null}
            </li>
          ))}
        </ul>
        <p className="mt-3 text-sm text-ink-slate">{t('edition.hiddenNote')}</p>
      </section>

      {(edition === 'lite' || data?.edition === 'lite') ? (
        <section className="rounded-lg border border-seam bg-panel p-4">
          <h2 className="mb-2 text-base font-semibold text-ink">{t('edition.communityAddsTitle')}</h2>
          <ul className="list-disc ps-5 text-sm text-ink" data-testid="edition-community-adds">
            {COMMUNITY_ADDS.map((id) => (
              <li key={id}>{t(`edition.adds.${id}`)}</li>
            ))}
          </ul>
        </section>
      ) : null}
    </StandardPage>
  )
}
