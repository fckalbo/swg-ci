import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { SearchIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command.jsx'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { api } from '@/shared/lib/api.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'

export function GlobalSearch() {
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const navigate = useNavigate()

  useEffect(() => {
    const down = (e) => {
      if (e.key === 'k' && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        setOpen((o) => !o)
      }
    }
    window.addEventListener('keydown', down)
    return () => window.removeEventListener('keydown', down)
  }, [])

  const search = useQuery({
    queryKey: ['global-search', q],
    queryFn: async () => {
      const { data } = await api.get('/api/search', { params: { q: q.trim() } })
      return data
    },
    enabled: open && q.trim().length >= 1,
    staleTime: 5_000,
  })

  function go(href) {
    setOpen(false)
    setQ('')
    if (href) navigate(href)
  }

  const groups = search.data?.groups ?? []

  return (
    <>
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="text-muted-foreground hidden gap-2 sm:inline-flex"
        onClick={() => setOpen(true)}
      >
        <SearchIcon className="size-4" />
        Search
        <kbd className="bg-muted pointer-events-none ml-1 hidden rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium sm:inline-block">
          ⌘K
        </kbd>
      </Button>
      <Button type="button" variant="ghost" size="icon-sm" className="sm:hidden" onClick={() => setOpen(true)}>
        <SearchIcon className="size-4" />
        <span className="sr-only">Search</span>
      </Button>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="overflow-hidden p-0 sm:max-w-xl" showCloseButton>
          <DialogTitle className="sr-only">Global search</DialogTitle>
          <DialogDescription className="sr-only">
            Search across policies, audit entries, scripts, and other console objects. Type a query and use arrow keys
            to choose a result.
          </DialogDescription>
          <Command shouldFilter={false} className="[&_[cmdk-group-heading]]:text-muted-foreground">
            <CommandInput
              placeholder="Search policies, audit, scripts…"
              value={q}
              onValueChange={setQ}
            />
            <CommandList>
              <CommandEmpty>
                {q.trim().length < 1
                  ? 'Type to search…'
                  : search.isFetching
                    ? 'Searching…'
                    : search.isError
                      ? formatApiError(search.error, 'Search failed')
                      : 'No results.'}
              </CommandEmpty>
              {groups.map((g) => (
                <CommandGroup key={g.id} heading={g.label}>
                  {(g.items ?? []).map((item, idx) => {
                    const key = `${g.id}-${idx}`
                    let label = ''
                    let href = item.href || '/'
                    if (g.id === 'policies') {
                      label = `${item.kind}: ${item.value}`
                    } else if (g.id === 'audit') {
                      label = `${item.action} · ${item.user_id ?? ''} · #${item.seq ?? ''}`
                    } else if (g.id === 'scripts') {
                      label = `${item.name} — ${item.description ?? ''}`
                    }
                    return (
                      <CommandItem key={key} value={key} onSelect={() => go(href)}>
                        {label}
                      </CommandItem>
                    )
                  })}
                </CommandGroup>
              ))}
            </CommandList>
          </Command>
        </DialogContent>
      </Dialog>
    </>
  )
}
