#!/usr/bin/env ruby
# frozen_string_literal: true

# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

require "optparse"
require "rbconfig"
require "tempfile"

root = File.expand_path("..", __dir__)
taxonomy_root = File.expand_path(ENV.fetch("REALLYME_IDENTITY_TAXONOMY_ROOT", File.join(root, "..", "identity-taxonomy")))
coverage = File.join(root, "conformance", "taxonomy")
options = {
  "repository" => "reallyme/ssi",
  "consumer-root" => root,
  "inventory" => File.join(taxonomy_root, "conformance", "inventory", "requirements.json"),
  "artifact-map" => File.join(coverage, "conformance-artifacts.yaml")
}
check = false
parser = OptionParser.new do |opts|
  opts.banner = "Usage: generate_taxonomy_conformance_ledger.rb --output PATH [options]"
  %w[repository consumer-root inventory evidence-map artifact-map].each do |name|
    opts.on("--#{name} VALUE") { |value| options[name] = value }
  end
  opts.on("--output PATH", "Ledger file in an existing directory outside SSI") { |value| options["output"] = value }
  opts.on("--check", "Check the existing ledger") { check = true }
  opts.on("-h", "--help", "Show these options") do
    puts opts
    exit
  end
end

begin
  parser.parse!
rescue OptionParser::ParseError
  warn parser.banner
  exit 64
end
unless options.key?("output") && ARGV.empty?
  warn parser.banner
  exit 64
end

begin
  output = File.realdirpath(options.fetch("output"))
  checkout_roots = [File.realpath(root), File.realpath(options.fetch("consumer-root"))]
rescue SystemCallError, ArgumentError
  warn "Cannot resolve the ledger output or SSI checkout path."
  exit 64
end

# Resolve symlinks before checking the output boundary for the Taxonomy license.
if checkout_roots.any? { |checkout| output.casecmp?(checkout) || output.downcase.start_with?("#{checkout.downcase}/") }
  warn "Write the separately licensed ledger outside the SSI checkout."
  exit 64
end
options["output"] = output

generator = File.join(taxonomy_root, "scripts", "generate_repository_conformance_ledger.rb")
arguments = [RbConfig.ruby, generator, *options.flat_map { |name, value| ["--#{name}", value] }]
arguments << "--check" if check
exec(*arguments) if options.key?("evidence-map")

require File.join(taxonomy_root, "scripts", "taxonomy_document.rb")
inventory = TaxonomyDocument.load_single(options.fetch("inventory"))
evidence = TaxonomyDocument.load_single(File.join(coverage, "conformance-evidence.yaml"))
identity_binding = TaxonomyDocument.load_single(File.join(coverage, "identity-binding-evidence.yaml"))
if evidence.slice("schema", "repository") != identity_binding.slice("schema", "repository")
  abort "SSI evidence maps use different schemas or repository owners"
end

entries = evidence.fetch("requirements").merge(identity_binding.fetch("requirements")) do
  abort "SSI evidence maps contain a duplicate requirement"
end
# The inventory selects the applicable requirement IDs. The generator validates their reviewed digests.
owned_ids = inventory.fetch("requirements").filter_map do |requirement|
  requirement.fetch("requirement_id") if requirement.fetch("owner_repository") == options.fetch("repository")
end
projected_evidence = evidence.merge("requirements" => entries.slice(*owned_ids))

status = Tempfile.create(["ssi-conformance-evidence", ".yaml"]) do |file|
  file.write(projected_evidence.to_yaml)
  file.flush
  system(*arguments, "--evidence-map", file.path)
  $?.exitstatus
end
exit(status || 1)
