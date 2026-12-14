import { describe, expect, it } from 'vitest';
import { ApiError, UiError } from '../lib/errors';
import { errorReport, errorText, type Translate } from './apiErrors';
import { messageFor, type Locale } from './I18nProvider';

/** The provider's `t`, without React. */
const translator = (locale: Locale): Translate => (key, values) => {
  let message = messageFor(locale, key);
  for (const [name, value] of Object.entries(values ?? {})) message = message.replaceAll(`{${name}}`, String(value));
  return message;
};
const it_ = translator('it');
const en = translator('en');

/** An API error as api.ts builds it from a MGMT-025 body. */
const server = (status: number, body: Record<string, unknown>, header?: string) =>
  new ApiError(String(body.error ?? ''), status, body.field as string | undefined, body, { requestId: header });

describe('server errors read in the UI language by their stable code (UI-005, MGMT-025)', () => {
  it('translates a code and fills in its params in both locales', () => {
    const error = server(400, { error: 'limit must be between 1 and 1000', code: 'value_out_of_range', field: 'limit', params: { min: 1, max: 1000 }, request_id: 'r1' });
    expect(errorText(error, it_)).toBe('Il valore deve essere compreso tra 1 e 1000.');
    expect(errorText(error, en)).toBe('The value must be between 1 and 1000.');
    const sort = server(400, { error: 'sort must be one of name, -name', code: 'invalid_sort', params: { allowed: ['name', '-name'] } });
    expect(errorText(sort, it_)).toBe('Ordinamento non riconosciuto. Valori accettati: name, -name.');
  });

  it('adds the request ID to a report, never to the text shown under a field', () => {
    const error = server(409, { error: 'zone already exists', code: 'zone_exists', field: 'name', request_id: 'abc123' });
    expect(errorText(error, it_)).toBe('Esiste già una zona con questo nome.');
    expect(errorReport(error, it_)).toBe('Esiste già una zona con questo nome. ID richiesta: abc123');
    expect(errorReport(error, en)).toBe('A zone with this name already exists. Request ID: abc123');
    // A body without request_id still carries the X-Request-Id header's ID.
    expect(errorReport(server(500, { error: 'internal server error', code: 'internal' }, 'hdr-9'), it_))
      .toBe('Il server non ha potuto completare l’operazione. ID richiesta: hdr-9');
  });

  it('quotes the DNS parser detail of an RDATA error and names the record of an import file', () => {
    const rdata = server(400, { error: 'invalid RDATA: bad address', code: 'invalid_rdata', field: 'records', params: { detail: 'bad address', record: 2, record_field: 'rdata' } });
    expect(errorText(rdata, it_)).toBe('Record 2 del file: Il valore non è valido per questo tipo di record. Dettaglio del parser DNS: bad address');
    expect(errorText(rdata, en)).toBe('Record 2 of the file: The value is not valid for this record type. DNS parser detail: bad address');
  });

  it('falls back to the server message only for an unknown code, and to the status for a body that is not an error', () => {
    expect(errorReport(server(409, { error: 'a newer refusal', code: 'from_the_future', request_id: 'f1' }), it_)).toBe('a newer refusal ID richiesta: f1');
    expect(errorText(server(400, { error: 'an older server message' }), it_)).toBe('an older server message');
    expect(errorText(new ApiError('Request failed (502)', 502), it_)).toBe('La richiesta non è riuscita (HTTP 502).');
  });

  it('translates the errors the UI raises itself', () => {
    expect(errorText(new ApiError('Failed to fetch', 0, undefined, undefined, { code: 'network_unavailable' }), it_))
      .toBe('Impossibile raggiungere il server. Controlla la connessione e riprova.');
    expect(errorText(new ApiError('Demo mode is read only', 403, undefined, undefined, { code: 'demo_read_only' }), en))
      .toBe('The demo is read only: nothing is saved.');
    expect(errorText(new UiError('errHealthPayload', 'The health response is not a health payload'), it_))
      .toBe('La risposta sulla salute del server non ha il formato atteso.');
    // A plain Error shows the page's own translated fallback when there is one.
    expect(errorText(new TypeError('x is undefined'), it_, 'Impossibile caricare le zone.')).toBe('Impossibile caricare le zone.');
  });
});
