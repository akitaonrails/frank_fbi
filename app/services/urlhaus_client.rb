require "net/http"
require "json"

class UrlhausClient
  API_BASE = "https://urlhaus-api.abuse.ch/v1"
  CACHE_TTL = 12.hours
  OPEN_TIMEOUT = 5
  READ_TIMEOUT = 10
  VALID_QUERY_STATUSES = %w[ok no_results].freeze

  def initialize
    @api_key = ENV["URLHAUS_AUTH_KEY"].presence || ENV["THREATFOX_AUTH_KEY"].presence || ""
  end

  def scan_url(url)
    cached = UrlScanResult.cached_result(url, "urlhaus")
    return cached_to_result(cached) if cached

    return nil if @api_key.blank?

    response = query_url(url)
    return nil unless response

    result = parse_response(response, url)
    return nil unless result

    cache_result(url, result)
    result
  rescue => e
    Rails.logger.error("UrlhausClient: Failed for #{url}: #{e.message}")
    nil
  end

  def scan_domain(domain)
    return nil if @api_key.blank? || domain.blank?

    response = query_host(domain)
    return nil unless response

    parse_host_response(response, domain)
  rescue => e
    Rails.logger.error("UrlhausClient: Failed for domain #{domain}: #{e.message}")
    nil
  end

  private

  def query_url(url)
    post_form("url/", url: url)
  end

  def query_host(host)
    post_form("host/", host: host)
  end

  def post_form(path, params)
    uri = URI("#{API_BASE}/#{path}")
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    http.open_timeout = OPEN_TIMEOUT
    http.read_timeout = READ_TIMEOUT

    request = Net::HTTP::Post.new(uri)
    request["Auth-Key"] = @api_key
    request.set_form_data(params)

    response = http.request(request)
    return nil unless response.is_a?(Net::HTTPSuccess)

    JSON.parse(response.body)
  end

  def parse_response(data, url)
    status = data["query_status"]
    return nil unless VALID_QUERY_STATUSES.include?(status)

    {
      url: url,
      malicious: status == "ok",
      url_status: data["url_status"],
      threat_type: data["threat"],
      tags: data["tags"],
      date_added: data["date_added"],
      source: "urlhaus"
    }
  end

  def parse_host_response(data, domain)
    status = data["query_status"]
    return nil unless VALID_QUERY_STATUSES.include?(status)

    online_count = status == "ok" ? online_urls_count(data) : 0

    {
      domain: domain,
      malicious: online_count > 0,
      urls_online: online_count,
      url_count: data["url_count"].to_i,
      blacklists: data["blacklists"],
      source: "urlhaus"
    }
  end

  def online_urls_count(data)
    if data.key?("urls")
      Array(data["urls"]).count { |entry| entry.is_a?(Hash) && entry["url_status"] == "online" }
    else
      data["urls_online"].to_i
    end
  end

  def cache_result(url, result)
    domain = URI.parse(url).host rescue nil

    UrlScanResult.find_or_initialize_by(url: url, source: "urlhaus").update!(
      domain: domain,
      malicious: result[:malicious],
      detection_count: result[:malicious] ? 1 : 0,
      scan_details: result,
      expires_at: CACHE_TTL.from_now
    )
  rescue ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid
    UrlScanResult.find_by(url: url, source: "urlhaus")&.update(
      domain: domain,
      malicious: result[:malicious],
      detection_count: result[:malicious] ? 1 : 0,
      scan_details: result,
      expires_at: CACHE_TTL.from_now
    )
  end

  def cached_to_result(cached)
    {
      url: cached.url,
      malicious: cached.malicious,
      threat_type: cached.scan_details&.dig("threat_type"),
      source: "urlhaus",
      cached: true
    }
  end
end
