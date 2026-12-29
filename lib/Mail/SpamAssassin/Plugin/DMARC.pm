# <@LICENSE>
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to you under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at:
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# </@LICENSE>
#
# Author: Giovanni Bechis <gbechis@apache.org>

=head1 NAME

Mail::SpamAssassin::Plugin::DMARC - check DMARC policy

=head1 SYNOPSIS

  loadplugin Mail::SpamAssassin::Plugin::DMARC

  ifplugin Mail::SpamAssassin::Plugin::DMARC
    header DMARC_PASS eval:check_dmarc_pass()
    describe DMARC_PASS DMARC pass policy
    tflags DMARC_PASS net nice
    score DMARC_PASS -0.001

    header DMARC_REJECT eval:check_dmarc_reject()
    describe DMARC_REJECT DMARC reject policy
    tflags DMARC_REJECT net
    score DMARC_REJECT 0.001

    header DMARC_QUAR eval:check_dmarc_quarantine()
    describe DMARC_QUAR DMARC quarantine policy
    tflags DMARC_QUAR net
    score DMARC_QUAR 0.001

    header DMARC_NONE eval:check_dmarc_none()
    describe DMARC_NONE DMARC none policy
    tflags DMARC_NONE net
    score DMARC_NONE 0.001

    header DMARC_MISSING eval:check_dmarc_missing()
    describe DMARC_MISSING Missing DMARC policy
    tflags DMARC_MISSING net
    score DMARC_MISSING 0.001

    header DMARC_PERMERROR eval:check_dmarc_permerror()
    describe DMARC_PERMERROR DMARC permanent error
    tflags DMARC_PERMERROR net
    score DMARC_PERMERROR 0.001

    header DMARC_TEMPERROR eval:check_dmarc_temperror()
    describe DMARC_TEMPERROR DMARC temporary error
    tflags DMARC_TEMPERROR net
    score DMARC_TEMPERROR 0.001
  endif

=head1 DESCRIPTION

This plugin checks if emails match DMARC policy, the plugin needs both DKIM
and SPF plugins enabled.

If the AuthRes plugin is loaded and has parsed a DMARC result from an
Authentication-Results header, that result will be used instead of
performing a local DMARC check with Mail::DMARC::PurePerl.  Both the
result and the published domain policy must be present in the
Authentication-Results header (via the C<policy.published-domain-policy>
property).  If either is missing, the plugin falls back to its own
Mail::DMARC::PurePerl-based validation.

=cut

package Mail::SpamAssassin::Plugin::DMARC;

use strict;
use warnings;
use re 'taint';

my $VERSION = 0.2;

use Mail::SpamAssassin;
use Mail::SpamAssassin::Plugin;
use Mail::SpamAssassin::Timeout;
use Mail::SpamAssassin::Util qw(is_fqdn_valid);

our @ISA = qw(Mail::SpamAssassin::Plugin);

sub dbg { my $msg = shift; Mail::SpamAssassin::Logger::dbg("DMARC: $msg", @_); }
sub info { my $msg = shift; Mail::SpamAssassin::Logger::info("DMARC: $msg", @_); }

sub new {
  my ($class, $mailsa) = @_;

  $class = ref($class) || $class;
  my $self = $class->SUPER::new($mailsa);
  bless ($self, $class);

  $self->set_config($mailsa->{conf});
  $self->register_eval_rule("check_dmarc_pass", $Mail::SpamAssassin::Conf::TYPE_HEAD_EVALS);
  $self->register_eval_rule("check_dmarc_reject", $Mail::SpamAssassin::Conf::TYPE_HEAD_EVALS);
  $self->register_eval_rule("check_dmarc_quarantine", $Mail::SpamAssassin::Conf::TYPE_HEAD_EVALS);
  $self->register_eval_rule("check_dmarc_none", $Mail::SpamAssassin::Conf::TYPE_HEAD_EVALS);
  $self->register_eval_rule("check_dmarc_missing", $Mail::SpamAssassin::Conf::TYPE_HEAD_EVALS);
  $self->register_eval_rule("check_dmarc_permerror", $Mail::SpamAssassin::Conf::TYPE_HEAD_EVALS);
  $self->register_eval_rule("check_dmarc_temperror", $Mail::SpamAssassin::Conf::TYPE_HEAD_EVALS);

  return $self;
}

sub set_config {
  my ($self, $conf) = @_;
  my @cmds;

=over 4

=item dmarc_save_reports ( 0 | 1 ) (default: 0)

Store DMARC reports using Mail::DMARC::Store, mail-dmarc.ini must be configured to save and send DMARC reports.

=cut

  push(@cmds, {
    setting => 'dmarc_save_reports',
    is_admin => 1,
    default => 0,
    type => $Mail::SpamAssassin::Conf::CONF_TYPE_BOOL,
  });

=item dmarc_timeout n (default: 10)

How many seconds to wait for a DMARC check to complete, before scanning
continues without the DMARC result. A numeric value is optionally suffixed
by a time unit (s, m, h, d, w, indicating seconds (default), minutes, hours,
days, weeks).

=back

=cut

  push(@cmds, {
    setting => 'dmarc_timeout',
    is_admin => 1,
    default => 10,
    type => $Mail::SpamAssassin::Conf::CONF_TYPE_DURATION,
  });

  $conf->{parser}->register_commands(\@cmds);
}

sub parsed_metadata {
  my ($self, $opts) = @_;
  my $pms = $opts->{permsgstatus};

  # Force waiting of SPF and DKIM results
  $pms->{dmarc_async_queue} = [];
}

sub _check_eval {
  my ($self, $pms, $result) = @_;

  if (exists $pms->{dmarc_async_queue}) {
    my $rulename = $pms->get_current_eval_rule_name();
    push @{$pms->{dmarc_async_queue}}, sub {
      if ($result->()) {
        $pms->got_hit($rulename, '', ruletype => 'header');
      } else {
        $pms->rule_ready($rulename);
      }
    };
    return; # return undef for async status
  }

  $self->_check_dmarc($pms);
  # make sure not to return undef, as this is not async anymore
  return $result->() || 0;
}

sub check_dmarc_pass {
  my ($self, $pms, $name) = @_;

  my $result = sub {
    defined $pms->{dmarc_result} &&
      $pms->{dmarc_result} eq 'pass' &&
      defined $pms->{dmarc_policy} &&
      $pms->{dmarc_policy} ne 'no policy available';
  };

  return $self->_check_eval($pms, $result);
}

sub check_dmarc_reject {
  my ($self, $pms, $name) = @_;

  my $result = sub {
    defined $pms->{dmarc_result} &&
      $pms->{dmarc_result} eq 'fail' &&
      defined $pms->{dmarc_policy} &&
      $pms->{dmarc_policy} eq 'reject';
  };

  return $self->_check_eval($pms, $result);
}

sub check_dmarc_quarantine {
  my ($self, $pms, $name) = @_;

  my $result = sub {
    defined $pms->{dmarc_result} &&
      $pms->{dmarc_result} eq 'fail' &&
      defined $pms->{dmarc_policy} &&
      $pms->{dmarc_policy} eq 'quarantine';
  };

  return $self->_check_eval($pms, $result);
}

sub check_dmarc_none {
  my ($self, $pms, $name) = @_;

  my $result = sub {
    defined $pms->{dmarc_result} &&
      $pms->{dmarc_result} eq 'fail' &&
      defined $pms->{dmarc_policy} &&
      $pms->{dmarc_policy} eq 'none';
  };

  return $self->_check_eval($pms, $result);
}

sub check_dmarc_missing {
  my ($self, $pms, $name) = @_;

  my $result = sub {
    defined $pms->{dmarc_result} &&
      defined $pms->{dmarc_policy} &&
      $pms->{dmarc_policy} eq 'no policy available';
  };

  return $self->_check_eval($pms, $result);
}

sub check_dmarc_permerror {
  my ($self, $pms, $name) = @_;

  my $result = sub {
    defined $pms->{dmarc_result} &&
      $pms->{dmarc_result} eq 'permerror';
  };

  return $self->_check_eval($pms, $result);
}

sub check_dmarc_temperror {
  my ($self, $pms, $name) = @_;

  my $result = sub {
    defined $pms->{dmarc_result} &&
      $pms->{dmarc_result} eq 'temperror';
  };

  return $self->_check_eval($pms, $result);
}

sub check_tick {
  my ($self, $opts) = @_;

  $self->_check_async_queue($opts->{permsgstatus});
}

sub check_cleanup {
  my ($self, $opts) = @_;

  # Finish it whether SPF and DKIM is ready or not
  $self->_check_async_queue($opts->{permsgstatus}, 1);
}

sub _check_async_queue {
  my ($self, $pms, $finish) = @_;

  return unless exists $pms->{dmarc_async_queue};

  # Check if SPF or DKIM is ready
  if ($finish || ($pms->{spf_checked} && $pms->{dkim_checked_signature})) {
    $self->_check_dmarc($pms);
    $_->() foreach (@{$pms->{dmarc_async_queue}});
    # No more async queueing needed.  If any evals are called later, they
    # will act on the results directly.
    delete $pms->{dmarc_async_queue};
  }
}

sub _check_dmarc {
  my ($self, $pms, $name) = @_;

  return if $pms->{dmarc_checked};
  $pms->{dmarc_checked} = 1;

  # Use AuthRes results if available (AuthRes plugin parsed A-R headers)
  if ($pms->{authres_result} && defined $pms->{authres_result}{dmarc}) {
    return if $self->_check_dmarc_authres($pms);
  }

  return unless $pms->is_dns_available();

  # Load DMARC module
  if (!exists $self->{has_mail_dmarc}) {
    my $eval_stat;
    eval {
      require Mail::DMARC::PurePerl;
    } or do {
      $eval_stat = $@ ne '' ? $@ : "errno=$!";  chomp $eval_stat;
    };
    if (!defined($eval_stat)) {
      dbg("using Mail::DMARC::PurePerl for DMARC checks");
      $self->{has_mail_dmarc} = 1;
    } else {
      dbg("cannot load Mail::DMARC::PurePerl: module: $eval_stat");
      dbg("Mail::DMARC::PurePerl is required for DMARC checks, DMARC checks disabled");
      $self->{has_mail_dmarc} = undef;
    }
  }

  return if !$self->{has_mail_dmarc};

  my $lasthop = $pms->{relays_external}->[0];
  if (!defined $lasthop) {
    dbg("no external relay found, skipping DMARC check");
    return;
  }

  my $from_addr = ($pms->get('From:first:addr'))[0];
  return if not defined $from_addr;
  return if index($from_addr, '@') == -1;
  my $from_domain = ($pms->get('From:first:addr:host'))[0];

  # the domain of the envelope sender the SPF result is for
  my ($mfrom_domain) = ($pms->{spf_sender} // '') =~ /([^\@]*)\z/;
  if (!is_fqdn_valid($mfrom_domain)) {
    dbg("no valid domain for an SPF mfrom result");
    undef $mfrom_domain;
  }

  my $spf_status = 'none';
  if ($pms->{spf_pass})         { $spf_status = 'pass'; }
  elsif ($pms->{spf_fail})      { $spf_status = 'fail'; }
  elsif ($pms->{spf_permerror}) { $spf_status = 'fail'; }
  elsif ($pms->{spf_none})      { $spf_status = 'fail'; }
  elsif ($pms->{spf_neutral})   { $spf_status = 'neutral'; }
  elsif ($pms->{spf_softfail})  { $spf_status = 'softfail'; }

  my $spf_helo_status = 'none';
  if ($pms->{spf_helo_pass})         { $spf_helo_status = 'pass'; }
  elsif ($pms->{spf_helo_fail})      { $spf_helo_status = 'fail'; }
  elsif ($pms->{spf_helo_permerror}) { $spf_helo_status = 'fail'; }
  elsif ($pms->{spf_helo_none})      { $spf_helo_status = 'fail'; }
  elsif ($pms->{spf_helo_neutral})   { $spf_helo_status = 'neutral'; }
  elsif ($pms->{spf_helo_softfail})  { $spf_helo_status = 'softfail'; }

  # the HELO name stands in for a null envelope sender (RFC 7208 2.4)
  if (!defined $mfrom_domain && $pms->{spf_helo_lasthop} &&
        is_fqdn_valid($lasthop->{lc_helo}) &&
        (($pms->get('EnvelopeFrom'))[0] // 'unknown') eq '') {
    ($mfrom_domain, $spf_status) = ($lasthop->{lc_helo}, $spf_helo_status);
  }

  my $dmarc = Mail::DMARC::PurePerl->new();
  # our resolver's settings, but each lookup is resent after 1 s, 3 s in all
  my $res = $self->{main}->{resolver}->get_resolver;
  $dmarc->set_resolver(Net::DNS::Resolver->new(
    nameservers => [$res->nameservers], port => $res->port,
    force_v4 => $res->force_v4, udppacketsize => $res->udppacketsize,
    tcp_timeout => $res->tcp_timeout, dnsrch => 0, defnames => 0,
    retrans => 1, retry => 2));
  $dmarc->source_ip($lasthop->{ip});
  $dmarc->header_from_raw($from_addr);

  my $suppl_attrib = $pms->{msg}->{suppl_attrib};
  my @signatures;
  if (defined $suppl_attrib && ref $suppl_attrib->{dkim_signatures}) {
    @signatures = @{$suppl_attrib->{dkim_signatures}};
  } elsif (ref($pms->{dkim_verifier})) {
    @signatures = $pms->{dkim_verifier}->signatures;
  }
  my @dkim;
  foreach my $signature (@signatures) {
    my($domain, $dkim_result) = ($signature->domain, $signature->result);
    # Mail::DMARC dies on a signature that has no domain or no result
    next if !defined $domain || !defined $dkim_result ||
            $signature->isa('Mail::DKIM::DkSignature');
    $dkim_result = 'temperror'  if $dkim_result eq 'invalid';
    push(@dkim, { domain => $domain, selector => $signature->selector,
                  result => $dkim_result,
                  human_result => $signature->result_detail });
    dbg("DKIM result for domain $domain: $dkim_result");
  }
  # an explicit "none" result so save_aggregate() doesn't choke on an unset
  # dkim field
  $dmarc->dkim(@dkim ? \@dkim : [{ domain => '', result => 'none' }]);

  my $result;
  my $timeout = $pms->{conf}->{dmarc_timeout};
  my $timer = Mail::SpamAssassin::Timeout->new(
                { secs => $timeout, deadline => $pms->{master_deadline} });
  my $err = $timer->run_and_catch(sub {
    # the HELO result only when there is no envelope sender domain
    $dmarc->spf([
      (defined $mfrom_domain ? {
        scope  => 'mfrom',
        domain => $mfrom_domain,
        result => $spf_status,
      } : {
        scope  => 'helo',
        domain => $lasthop->{lc_helo},
        result => $spf_helo_status,
      }),
    ]);
    $result = $dmarc->validate();
  });
  if ($timer->timed_out()) {
    dbg("timed out after $timeout s evaluating domain $from_domain");
    return;
  }
  if ($err) {
    dbg("error while evaluating domain $from_domain: $err");
    return;
  }

  if (defined $result and ($result->result ne 'none') and (defined $result->{published}) and ($result->published->can('stringify'))) {
    dbg("Evaluated DMARC record \"" . $result->published->stringify . "\" for domain $from_domain");
  }

  $pms->{dmarc_result} = $result->result;
  if ($self->_check_arc_override($pms)) {
    $result->{result} = 'pass';
    $result->reason->[0]{type} = 'local_policy';
    $result->reason->[0]{comment} = "arc=pass (trusted ARC sealer)";
    # ARC override changed result to pass, set policy from original
    # disposition and skip normal policy lookup which would fail
    $pms->{dmarc_policy} = $result->disposition || 'no policy available';
    dbg("result: pass (ARC override), original policy: $pms->{dmarc_policy}");
  } elsif (defined $pms->{dmarc_result}) {
    if (defined $result->reason->[0]{comment} &&
          $result->reason->[0]{comment} eq 'too many policies') {
      dbg("result: permerror (too many policies)");
      $pms->{dmarc_result} = 'permerror';
      $pms->{dmarc_policy} = 'permerror';
    } elsif ($result->result eq 'pass') {
      dbg("result: pass");
      my $policy = eval { $result->published->p };
      if (!defined $policy) {
        dbg("result: pass but no published policy available");
        $pms->{dmarc_policy} = 'no policy available';
        return;
      }
      $pms->{dmarc_policy} = $policy;
    } elsif ($result->result ne 'none') {
      dbg("result: $result->{result}, disposition: $result->{disposition}, dkim: $result->{dkim}, spf: $result->{spf} (spf: $spf_status, spf_helo: $spf_helo_status)");
      $pms->{dmarc_policy} = $result->disposition;
    } else {
      dbg("result: no policy available");
      $pms->{dmarc_policy} = 'no policy available';
    }
  }

  if (defined $pms->{dmarc_result} && $pms->{conf}->{dmarc_save_reports}) {
    my $rua = eval { $result->published()->rua(); };
    if (defined $rua && index($rua, 'mailto:') >= 0) {
      # checking the rua addresses makes DNS queries: within dmarc_timeout too
      my $save_timer = Mail::SpamAssassin::Timeout->new(
                    { secs => $timeout, deadline => $pms->{master_deadline} });
      my $save_err = $save_timer->run_and_catch(sub { $dmarc->save_aggregate(); });
      if ($save_timer->timed_out()) {
        info("report could not be saved: timed out after $timeout s");
      } elsif (defined $save_err) {
        info("report could not be saved: $save_err");
      } else {
        dbg("report will be sent to $rua");
      }
    }
  }
}

sub _check_dmarc_authres {
  my ($self, $pms) = @_;

  my $result = $pms->{authres_result}{dmarc};

  my $policy;
  if ($result eq 'none') {
    # dmarc=none means no DMARC record published, no policy to look up
    $policy = 'no policy available';
  } elsif ($result eq 'permerror' || $result eq 'temperror') {
    # error results are terminal, no point in falling back to local check
    $pms->{dmarc_result} = $result;
    $pms->{dmarc_policy} = $result;
    dbg("using Authentication-Results: result=%s", $result);
    return 1;
  } else {
    # Try to get policy from A-R header properties
    foreach my $parsed (@{$pms->{authres_parsed}{dmarc} || []}) {
      my $props = $parsed->{properties} || {};
      if ($props->{policy}) {
        # policy.published-domain-policy (e.g. Mail::Milter::Authentication)
        $policy = $props->{policy}{'published-domain-policy'};
        last if defined $policy;
      }
    }
  }

  if (!defined $policy) {
    # No policy in A-R header, fall back to Mail::DMARC::PurePerl
    dbg("A-R header has no policy properties, falling back to local check");
    return 0;
  }

  $pms->{dmarc_result} = $result;
  $pms->{dmarc_policy} = lc($policy);
  dbg("using Authentication-Results: result=%s, policy=%s", $result, $pms->{dmarc_policy});

  $self->_check_arc_override($pms);
  return 1;
}

sub _check_arc_override {
  my ($self, $pms) = @_;

  return if !defined $pms->{dmarc_result} || $pms->{dmarc_result} eq 'pass';
  return unless $pms->{arc_auth_results};

  # a sealer's dmarc result is for the From domain that it names
  my $from_domain = lc(($pms->get('From:first:addr:host'))[0] // '');
  return if $from_domain eq '';

  foreach my $aar (@{$pms->{arc_auth_results}}) {
    my $dmarc_aar = $aar->{results}{dmarc};
    next if !$dmarc_aar || $dmarc_aar->{result} ne 'pass';
    if (lc($dmarc_aar->{properties}{header}{from} // '') ne $from_domain) {
      dbg("trusted ARC AAR i=%s: dmarc=pass is not for %s",
          $aar->{arc_index}, $from_domain);
      next;
    }
    dbg("DMARC overridden by trusted ARC AAR i=%s: dmarc=%s",
        $aar->{arc_index}, $dmarc_aar->{result});
    $pms->{dmarc_result} = 'pass';
    return 1;
  }

  return 0;
}

# Version features
sub has_dmarc_errors { 1 }

1;

