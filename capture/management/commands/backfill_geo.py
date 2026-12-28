# capture/management/commands/backfill_geo.py
import time
import json
from django.core.management.base import BaseCommand
from django.db import transaction
from django.db.models import Q

# Try to import your project's lookup; if missing, use a safe stub.
try:
    # adjust this import if your lookup function lives elsewhere
    from capture.geo import lookup_ip
except Exception:
    lookup_ip = None

# Try to import Packet model (adjust app name if needed)
from capture.models import Packet


def normalize_geo_result(res):
    """
    Turn the various shapes lookup_ip() might return into a dict:
      {'lat': float|None, 'lon': float|None, 'country': str|None, 'org': str|None}

    Accepts:
      - None -> all None
      - dict with keys like lat/lon/latitude/longitude/country/org/organization
      - tuple/list where first two items are lat, lon, optional next are country/org
      - other -> logged by caller as unexpected
    """
    out = {'lat': None, 'lon': None, 'country': None, 'org': None}
    if res is None:
        return out

    # dict-like
    if isinstance(res, dict):
        # common variants
        out['lat'] = res.get('lat') or res.get('latitude') or res.get('Lat') or res.get('Latitude')
        out['lon'] = res.get('lon') or res.get('longitude') or res.get('Lon') or res.get('Longitude')
        out['country'] = res.get('country') or res.get('country_name') or res.get('countryCode')
        out['org'] = res.get('org') or res.get('organization') or res.get('isp') or res.get('provider')
        return out

    # list/tuple
    if isinstance(res, (list, tuple)):
        if len(res) >= 1:
            out['lat'] = res[0]
        if len(res) >= 2:
            out['lon'] = res[1]
        if len(res) >= 3:
            out['country'] = res[2]
        if len(res) >= 4:
            out['org'] = res[3]
        return out

    # single scalar? try nothing, caller will log unexpected type
    return out


class Command(BaseCommand):
    help = 'Backfill lat/lon (and optional country/org) for Packet rows using lookup_ip().'

    def add_arguments(self, parser):
        parser.add_argument(
            '--batch', '-b', type=int, default=100,
            help='How many packets to process per DB commit (default: 100).'
        )
        parser.add_argument(
            '--limit', '-l', type=int, default=None,
            help='Total number of packets to process (default: all missing).'
        )
        parser.add_argument(
            '--sleep', '-s', type=float, default=0.0,
            help='Seconds to sleep between batches (default: 0). Useful to avoid rate limits.'
        )
        parser.add_argument(
            '--dry-run', action='store_true',
            help='Do not save changes; just report what would be done.'
        )
        parser.add_argument(
            '--src-ip-only', action='store_true',
            help='Only backfill using packet.src_ip (default uses src_ip).'
        )

    def handle(self, *args, **options):
        batch_size = options['batch']
        limit = options['limit']
        sleep_sec = options['sleep']
        dry_run = options['dry_run']

        self.stdout.write(self.style.NOTICE(f"Backfill geo: batch={batch_size} limit={limit} sleep={sleep_sec} dry_run={dry_run}"))

        if lookup_ip is None:
            self.stdout.write(self.style.WARNING(
                "No lookup_ip() found (capture.geo.lookup_ip). "
                "Command will still run but won't populate geo values."
            ))

        # Query packets that are missing lat or lon (or both).
        qs = Packet.objects.filter(Q(lat__isnull=True) | Q(lon__isnull=True))

        # optionally limit
        total_missing = qs.count()
        to_process = total_missing if limit is None else min(limit, total_missing)
        self.stdout.write(f"Packets missing geo: {total_missing}. Will process: {to_process}.")

        processed = 0
        success = 0
        errors = 0

        # iterate in slices to avoid loading all into memory
        pk_iter = qs.order_by('id').values_list('id', flat=True)

        # if limit provided, slice the iterator (we can't slice a queryset after values_list easily in some DBs)
        if limit is not None:
            pk_iter = list(pk_iter[:limit])

        try:
            # process in batches
            for i in range(0, len(pk_iter), batch_size):
                batch_pks = pk_iter[i:i + batch_size]
                if not batch_pks:
                    break

                # fetch objects for this batch
                batch_objs = list(Packet.objects.filter(id__in=batch_pks))

                # Keep track of saves for update_fields
                for pkt in batch_objs:
                    processed += 1
                    try:
                        src_ip = getattr(pkt, 'src_ip', None)
                        if not src_ip:
                            # nothing to lookup
                            self.stdout.write(f"[{processed}/{to_process}] id={pkt.id} no src_ip; skipping.")
                            continue

                        # call lookup if available
                        res = None
                        if lookup_ip:
                            try:
                                res = lookup_ip(src_ip)
                            except Exception as e:
                                # If the lookup function itself errors for this IP, log and continue
                                errors += 1
                                self.stderr.write(f"lookup_ip error for id={pkt.id} ip={src_ip!r}: {e}")
                                continue

                        normalized = normalize_geo_result(res)

                        # If normalized contains no lat/lon, just log and continue
                        lat = normalized['lat']
                        lon = normalized['lon']
                        country = normalized.get('country')
                        org = normalized.get('org')

                        if lat is None or lon is None:
                            self.stdout.write(f"[{processed}/{to_process}] id={pkt.id} ip={src_ip} => no lat/lon (lookup returned: {repr(res)})")
                            continue

                        # convert to floats (guard against bad types)
                        try:
                            lat = float(lat)
                            lon = float(lon)
                        except Exception:
                            self.stderr.write(f"bad lat/lon types for id={pkt.id} ip={src_ip}: lat={lat!r} lon={lon!r}")
                            errors += 1
                            continue

                        # Prepare update_fields list only for fields that exist on model
                        update_fields = []
                        if getattr(pkt, 'lat', None) != lat:
                            pkt.lat = lat
                            update_fields.append('lat')
                        if getattr(pkt, 'lon', None) != lon:
                            pkt.lon = lon
                            update_fields.append('lon')

                        # optional fields: country / organization (names might differ on your model)
                        if hasattr(pkt, 'country') and country:
                            if getattr(pkt, 'country', None) != country:
                                pkt.country = country
                                update_fields.append('country')
                        if hasattr(pkt, 'organization') and org:
                            if getattr(pkt, 'organization', None) != org:
                                pkt.organization = org
                                update_fields.append('organization')
                        # Also consider 'org' vs 'organization' naming: try both
                        if not hasattr(pkt, 'organization') and hasattr(pkt, 'org') and org:
                            if getattr(pkt, 'org', None) != org:
                                pkt.org = org
                                update_fields.append('org')

                        if not update_fields:
                            self.stdout.write(f"[{processed}/{to_process}] id={pkt.id} ip={src_ip} lat/lon already set (no changes).")
                            continue

                        # Save (or simulate if dry-run)
                        if dry_run:
                            self.stdout.write(f"[DRY] id={pkt.id} would set lat={lat} lon={lon} fields={update_fields}")
                            success += 1
                        else:
                            try:
                                with transaction.atomic():
                                    pkt.save(update_fields=update_fields)
                                success += 1
                                self.stdout.write(f"[{processed}/{to_process}] id={pkt.id} saved lat={lat} lon={lon} fields={update_fields}")
                            except Exception as e:
                                errors += 1
                                self.stderr.write(f"error saving id={pkt.id}: {e}")

                    except Exception as e:
                        errors += 1
                        self.stderr.write(f"error processing id={getattr(pkt,'id',None)}: {e}")

                # small pause between batches (if requested)
                if sleep_sec:
                    time.sleep(sleep_sec)

                # progress check: stop early if we've reached limit (only relevant when we built pk_iter as sliced)
                if limit is not None and processed >= limit:
                    break

            # finished
            self.stdout.write(self.style.SUCCESS(
                f"Finished: processed={processed} success={success} errors={errors}"
            ))

        except KeyboardInterrupt:
            self.stdout.write(self.style.WARNING("Interrupted by user (KeyboardInterrupt)."))
            self.stdout.write(f"Processed so far: processed={processed} success={success} errors={errors}")
