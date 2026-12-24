/**
 * What to check when a request to the system under test failed. Connector errors are precise but terse
 * ("ConnectError: All connection attempts failed"); this adds the next step in plain words. One helper
 * for every place that shows a failed exchange: Test Connection, the result rows and Chat.
 */
/** ``outcome``: a result's ``Outcome`` (typed as a string, as chat messages carry it). */
export function connectionAdvice(outcome: string | null | undefined, httpStatus?: number | null): string | null {
  switch (outcome) {
    case 'network_error':
      return 'The target could not be reached. Check that it is running and that its address and port are right.'
    case 'timeout':
      return 'The target did not answer in time. Check that it is running; a slow model may need a longer timeout in the target’s pacing.'
    case 'rate_limited':
      return 'The target is limiting the request rate. Lower the requests per minute in the target’s pacing, or wait and run again.'
    case 'http_error':
      if (httpStatus === 401 || httpStatus === 403) return 'The target refused the credentials. Check the API key, token or login in its configuration.'
      if (httpStatus === 404) return 'The address was not found. Check the base URL and the path in the target’s configuration.'
      if (httpStatus === 405 || httpStatus === 415 || httpStatus === 422 || httpStatus === 400) return 'The target rejected the request. Compare the request body and headers in its configuration with what the system expects.'
      if (httpStatus != null && httpStatus >= 500) return 'The target failed while answering. Its own logs say why.'
      return null
    default:
      return null
  }
}
