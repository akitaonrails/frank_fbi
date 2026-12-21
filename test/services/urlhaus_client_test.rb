require "test_helper"

class UrlhausClientTest < ActiveSupport::TestCase
  setup do
    @original_urlhaus_key = ENV["URLHAUS_AUTH_KEY"]
    @original_threatfox_key = ENV["THREATFOX_AUTH_KEY"]
    ENV["URLHAUS_AUTH_KEY"] = "test-urlhaus-key"
    ENV["THREATFOX_AUTH_KEY"] = ""
    @client = UrlhausClient.new
  end

  teardown do
    ENV["URLHAUS_AUTH_KEY"] = @original_urlhaus_key
    ENV["THREATFOX_AUTH_KEY"] = @original_threatfox_key
  end

  test "scan_url sends Auth-Key header and marks query_status ok as malicious" do
    url = "http://sskymedia.com/VMYB-ht_JAQo-gi/INV/payload.exe"
    stub_request(:post, "https://urlhaus-api.abuse.ch/v1/url/")
      .with(
        headers: { "Auth-Key" => "test-urlhaus-key" },
        body: { "url" => url }
      )
      .to_return(
        status: 200,
        body: {
          query_status: "ok",
          url_status: "online",
          threat: "malware_download",
          tags: %w[exe Heodo],
          date_added: "2026-12-01 07:45:05 UTC"
        }.to_json,
        headers: { "Content-Type" => "application/json" }
      )

    result = @client.scan_url(url)

    assert_not_nil result
    assert_equal true, result[:malicious]
    assert_equal "malware_download", result[:threat_type]
    assert_equal "online", result[:url_status]
    assert_equal "urlhaus", result[:source]

    cached = UrlScanResult.find_by(url: url, source: "urlhaus")
    assert_not_nil cached
    assert_equal true, cached.malicious
    assert_equal 1, cached.detection_count
  end

  test "scan_url marks query_status no_results as clean and caches it" do
    url = "https://safe-example.org/welcome"
    stub_request(:post, "https://urlhaus-api.abuse.ch/v1/url/")
      .with(
        headers: { "Auth-Key" => "test-urlhaus-key" },
        body: { "url" => url }
      )
      .to_return(
        status: 200,
        body: { query_status: "no_results" }.to_json,
        headers: { "Content-Type" => "application/json" }
      )

    result = @client.scan_url(url)

    assert_not_nil result
    assert_equal false, result[:malicious]

    cached = UrlScanResult.find_by(url: url, source: "urlhaus")
    assert_not_nil cached
    assert_equal false, cached.malicious
    assert_equal 0, cached.detection_count
  end

  test "scan_url returns nil and does not cache on API error query_status" do
    url = "not-a-valid-url"
    stub_request(:post, "https://urlhaus-api.abuse.ch/v1/url/")
      .with(headers: { "Auth-Key" => "test-urlhaus-key" })
      .to_return(
        status: 200,
        body: { query_status: "invalid_url" }.to_json,
        headers: { "Content-Type" => "application/json" }
      )

    result = @client.scan_url(url)

    assert_nil result
    assert_nil UrlScanResult.find_by(url: url, source: "urlhaus")
  end

  test "scan_url falls back to THREATFOX_AUTH_KEY when URLHAUS_AUTH_KEY is blank" do
    ENV["URLHAUS_AUTH_KEY"] = ""
    ENV["THREATFOX_AUTH_KEY"] = "shared-abusech-key"
    client = UrlhausClient.new
    url = "https://fallback-check.example/file.bin"

    stub = stub_request(:post, "https://urlhaus-api.abuse.ch/v1/url/")
      .with(headers: { "Auth-Key" => "shared-abusech-key" })
      .to_return(
        status: 200,
        body: { query_status: "no_results" }.to_json,
        headers: { "Content-Type" => "application/json" }
      )

    result = client.scan_url(url)

    assert_not_nil result
    assert_requested stub
  end

  test "scan_url and scan_domain return nil without HTTP request when no auth key is configured" do
    ENV["URLHAUS_AUTH_KEY"] = ""
    ENV["THREATFOX_AUTH_KEY"] = ""
    client = UrlhausClient.new

    assert_nil client.scan_url("https://unauthenticated-check.example/path")
    assert_nil client.scan_domain("unauthenticated-check.example")
    assert_not_requested :any, /urlhaus-api\.abuse\.ch/
  end

  test "scan_url still returns fresh cached result even when auth key is blank" do
    ENV["URLHAUS_AUTH_KEY"] = ""
    ENV["THREATFOX_AUTH_KEY"] = ""
    url = "https://cached-malicious.example/drop.exe"
    UrlScanResult.create!(
      url: url,
      source: "urlhaus",
      malicious: true,
      detection_count: 1,
      scan_details: { url: url, malicious: true, threat_type: "malware_download" },
      expires_at: 1.hour.from_now
    )

    result = UrlhausClient.new.scan_url(url)

    assert_not_nil result
    assert_equal true, result[:cached]
    assert_equal true, result[:malicious]
    assert_equal "malware_download", result[:threat_type]
  end

  test "scan_domain counts online urls from official host response schema" do
    stub_request(:post, "https://urlhaus-api.abuse.ch/v1/host/")
      .with(
        headers: { "Auth-Key" => "test-urlhaus-key" },
        body: { "host" => "vektorex.com" }
      )
      .to_return(
        status: 200,
        body: {
          query_status: "ok",
          host: "vektorex.com",
          url_count: "3",
          blacklists: { "spamhaus_dbl" => "abused_legit_malware", "surbl" => "not listed" },
          urls: [
            { "id" => "1", "url_status" => "online", "threat" => "malware_download" },
            { "id" => "2", "url_status" => "offline", "threat" => "malware_download" },
            { "id" => "3", "url_status" => "online", "threat" => "malware_download" }
          ]
        }.to_json,
        headers: { "Content-Type" => "application/json" }
      )

    result = @client.scan_domain("vektorex.com")

    assert_not_nil result
    assert_equal true, result[:malicious]
    assert_equal 2, result[:urls_online]
    assert_equal 3, result[:url_count]
  end

  test "scan_domain is not malicious when host only has historical offline urls" do
    stub_request(:post, "https://urlhaus-api.abuse.ch/v1/host/")
      .with(headers: { "Auth-Key" => "test-urlhaus-key" })
      .to_return(
        status: 200,
        body: {
          query_status: "ok",
          host: "cleaned-site.example",
          url_count: "1",
          blacklists: { "spamhaus_dbl" => "not listed", "surbl" => "not listed" },
          urls: [
            { "id" => "1", "url_status" => "offline", "threat" => "malware_download" }
          ]
        }.to_json,
        headers: { "Content-Type" => "application/json" }
      )

    result = @client.scan_domain("cleaned-site.example")

    assert_not_nil result
    assert_equal false, result[:malicious]
    assert_equal 0, result[:urls_online]
    assert_equal 1, result[:url_count]
  end

  test "scan_domain returns nil on invalid_host query_status" do
    stub_request(:post, "https://urlhaus-api.abuse.ch/v1/host/")
      .with(headers: { "Auth-Key" => "test-urlhaus-key" })
      .to_return(
        status: 200,
        body: { query_status: "invalid_host" }.to_json,
        headers: { "Content-Type" => "application/json" }
      )

    assert_nil @client.scan_domain("bad..host")
  end
end
