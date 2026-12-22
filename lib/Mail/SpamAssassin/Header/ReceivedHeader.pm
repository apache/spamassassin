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

package Mail::SpamAssassin::Header::ReceivedHeader;
use strict;
use warnings FATAL => 'all';

use Mail::SpamAssassin::Header;

use parent qw(Mail::SpamAssassin::Header);

#
# RFC 5321/5322 lexical primitives, compiled once at file scope.
#
# A quoted-string is consumed as a single token *before* any clause-keyword
# test, so an envelope address local-part such as "user with ESMTPA x" can
# never be mistaken for the server's own "with ESMTPA" words. The same is true
# for comments and domain-literals. This is what makes the parser resistant to
# header-injection attacks and correct for legitimate quoted addresses like
# <"john (sales)"@example.com> or <"doe;john"@example.com>.
#
my $QUOTED_STRING  = qr/"(?:\\.|[^"\\])*"/;
my $DOMAIN_LITERAL = qr/\[(?:\\.|[^\]\\])*\]/;
# nested, escape-aware comment. (?-1) recurses *this* group, so the pattern
# stays correct if interpolated elsewhere.
my $COMMENT        = qr/(\((?:\\.|[^()\\]++|(?-1))*+\))/;
# a plain atom: a run of characters that is none of whitespace, a comment or
# domain-literal opener, or a quote. Note that '<' and '>' stay *inside* atoms
# (so "helo=..." style values are not split), but '"' always terminates an
# atom so a quoted-string that immediately follows '<' is lexed on its own.
my $ATOM           = qr/[^\s()\[\]"]+/;

#
# Clause-boundary keywords, kept as data so the set is cheap to extend. Each is
# matched only against a whole already-lexed atom (never a substring), so words
# like "withheld", "forged" or "identity" never trigger a boundary.
#
# 'via' is included because it is a genuine top-level clause that may appear
# either before or after 'by' (e.g. "... via ESMTP by mrelay" and
# "by host via smtpd ..."). Non-standard bare words such as Exim's "tls
# <cipher>" are deliberately *not* keywords: they remain ordinary value text of
# whatever clause is open, which is safe because the next recognised keyword
# always closes that clause.
#
my %CLAUSE_KEYWORD = (
  from => 1,
  by   => 1,
  via  => 1,
  with => 1,
  id   => 1,
  for  => 1,
);
my $CLAUSE_RE = do {
  my $alt = join '|',
    map { quotemeta } sort { length($b) <=> length($a) } keys %CLAUSE_KEYWORD;
  qr/\A(?:$alt)\z/i;
};

# an envelope address carried in a comment, e.g.
#   (envelope-from <x@y>)  (envelope-sender <x@y>)  (return-path: <x@y>)
my $ENVFROM_RE = qr/^(?:return-path:?|envelope-(?:from|sender))[ =:]\s*(.*?)\s*$/is;

=head1 NAME

Mail::SpamAssassin::Header::ReceivedHeader - a lexical parser for Received headers

=head1 SYNOPSIS

    my $hdr = Mail::SpamAssassin::Header::ReceivedHeader->new(
        'from a.example (a.example [192.0.2.1]) by b.example (Postfix) '.
        'with ESMTP id ABC for <user@example.com>');
    print $hdr->with;      # ESMTP
    print $hdr->id;        # ABC
    print $hdr->by;        # b.example (Postfix)

=head1 DESCRIPTION

This class tokenizes a C<Received:> header value once into its structural
clauses (C<from>, C<by>, C<via>, C<with>, C<id>, C<for>), the envelope sender
(C<envfrom>), and the list of parenthesized C<comments>, and exposes them
through accessors.

Note that the IP address, reverse-DNS name, HELO name and IDENT string are
deliberately B<not> exposed: they are not RFC clauses but values that MTAs
place, in inconsistent ways, inside the free-form from-clause and its comments.
Deciding which token is the real IP (versus a HELO literal or an ident address)
needs per-MTA knowledge that lives in a format-specific parser, so that
parser extracts them itself.

Exposing the clauses this way lets a caller match against an individual clause
(e.g. C<< $hdr->with >>) rather than re-scanning the whole raw line. Because
quoted strings, comments and domain-literals are consumed as whole lexical
tokens before any clause keyword is recognised, attacker-controlled
envelope-address text cannot be misread as one of the server's own tokens, and
legitimate quoted addresses containing C<(>, C<)>, C<;> or C<< > >> are parsed
correctly.

=head1 CAVEATS

The input is expected to be a single line with whitespace already collapsed to
single spaces (as the caller is expected to do before constructing this object);
the lexer does not fold or unfold lines itself.

A genuinely malformed header (one that cannot be tokenized) causes C<new> to
die; callers wrap construction in C<eval> and treat the header as unparseable.

=head1 METHODS

=over 4

=item new($value)

Creates a new instance of the class. Accepts the raw (whitespace-collapsed)
header value as a string and parses it.

=cut

sub new {
  my ($class, $value) = @_;
  my $self = $class->SUPER::new($value);
  $self->{clauses}  = {};   # keyword => scalar value
  $self->{comments} = [];   # ordered list of comment strings (outer parens removed)
  $self->{clause_comments} = {};  # clause name => [comment strings in that clause]
  bless $self, $class;
  $self->_parse($value);
  return $self;
}

=item from(), by(), via(), with(), id(), for()

Return the text of the named clause, or C<undef> if the clause was absent. An
empty but present clause returns the empty string.

=cut

sub from { $_[0]->{clauses}->{from} }
sub by   { $_[0]->{clauses}->{by} }
sub via  { $_[0]->{clauses}->{via} }
sub with { $_[0]->{clauses}->{with} }
sub id   { $_[0]->{clauses}->{id} }
sub for  { $_[0]->{clauses}->{for} }

=item envfrom()

Returns the envelope sender taken from an C<(envelope-from E<lt>xE<gt>)>,
C<(envelope-sender E<lt>xE<gt>)> or C<(return-path E<lt>xE<gt>)> comment, with
surrounding angle brackets removed and any quoted local-part preserved, or
C<undef> if none was present.

=cut

sub envfrom { $_[0]->{envfrom} }

=item comments()

Returns the ordered list of parenthesized comment strings (outer parens
removed) in list context, or an array reference in scalar context.

=cut

sub comments { wantarray ? @{$_[0]->{comments}} : $_[0]->{comments} }

=item from_comments(), by_comments(), via_comments(), with_comments(), id_comments(), for_comments()

Return the parenthesized comments (outer parens removed) that appeared inside
the named clause, as a list in list context or an array reference in scalar
context (empty if the clause had no comments). This lets a caller distinguish a
comment the receiving server wrote on its own clause (for example the
C<(via HTTP)> in C<< by host (via HTTP) >>, which is trustworthy) from a comment
in the client-controlled C<from> clause (which is not).

=cut

sub _clause_comments {
  my ($self, $clause) = @_;
  my $list = $self->{clause_comments}->{$clause} || [];
  return wantarray ? @$list : $list;
}

sub from_comments { shift->_clause_comments('from') }
sub by_comments   { shift->_clause_comments('by') }
sub via_comments  { shift->_clause_comments('via') }
sub with_comments { shift->_clause_comments('with') }
sub id_comments   { shift->_clause_comments('id') }
sub for_comments  { shift->_clause_comments('for') }

#
# Scan the value left-to-right into clauses. A cursor-based single pass, in the
# style of Mail::SpamAssassin::Header::ParameterHeader.
#
sub _parse {
  my ($self, $raw) = @_;
  return unless defined $raw && length $raw;

  # The "(from ..." variant (e.g. Norton AntiVirus Gateway:
  #   "(from localhost [24.180.47.240]) by host.name (NAVGW ...) with ...")
  # wraps the source-info in a pseudo-comment whose ')' is not a real RFC
  # comment close. Strip the leading "(from " and the single ')' that balances
  # it, so the remainder tokenizes cleanly; 'from' is then the first atom.
  if ($raw =~ s/^\(from /from /i) {
    # the orphaned closing ')' is the first ')' that appears before any '(';
    # remove just that one
    if ($raw =~ /^([^()]*)\)/) {
      substr($raw, length($1), 1) = '';
    }
  }

  my $cur;        # name of the clause currently being accumulated
  my @buf;        # pieces of the current clause's value
  my %seen;       # keywords that have already opened a clause
  pos($raw) = 0;

  while (pos($raw) < length $raw) {
    if ($raw =~ /\G\s+/gc) {
      push @buf, ' ' if @buf;
      next;
    }
    if ($raw =~ /\G($COMMENT)/gc) {
      my $comment = $1;
      $self->_handle_comment($comment, $cur);
      push @buf, $comment if defined $cur;
      next;
    }
    if ($raw =~ /\G($QUOTED_STRING)/gc) {
      push @buf, $1;
      next;
    }
    if ($raw =~ /\G($DOMAIN_LITERAL)/gc) {
      push @buf, $1;
      next;
    }
    if ($raw =~ /\G($ATOM)/gc) {
      my $atom = $1;
      # A recognised keyword opens its clause only the FIRST time it is seen.
      # Each RFC clause (from/by/via/with/id/for) legitimately appears once; a
      # second occurrence (e.g. XMail's non-standard trailing "from <sender>")
      # is not a new clause boundary -- it stays as ordinary text of the
      # currently active clause, so it cannot displace the real first clause.
      if ($atom =~ $CLAUSE_RE && !$seen{lc $atom}) {
        $self->_commit_clause($cur, \@buf) if defined $cur;
        @buf = ();
        $cur = lc $atom;
        $seen{$cur} = 1;
        next;
      }
      push @buf, $atom;
      next;
    }
    # An unterminated comment that runs to the end of the line (a common
    # real-world truncation, e.g. a cut-off "(Jetsend MTA ...") is harmless:
    # there is nothing after it to mis-scope, so consume the remainder as one
    # comment rather than rejecting the whole header.
    if ($raw =~ /\G(\(.*)\z/s) {
      my $comment = $1;
      $self->_handle_comment($comment, $cur);
      push @buf, $comment if defined $cur;
      last;
    }
    # anything else unmatched (e.g. an unbalanced quote or a stray close paren
    # with real tokens after it) means the header is malformed
    die "ReceivedHeader: cannot tokenize at offset ".pos($raw)."\n";
  }
  $self->_commit_clause($cur, \@buf) if defined $cur;

  $self->_post_process;
  return;
}

#
# Join a clause's buffered pieces and store it. Each clause is committed once
# (a repeated keyword is not treated as a boundary; see _parse), so there is no
# existing value to merge with.
#
sub _commit_clause {
  my ($self, $name, $buf) = @_;
  my $value = join('', @$buf);
  $value =~ s/^\s+//; $value =~ s/\s+$//;
  $self->{clauses}->{$name} = $value;
  return;
}

#
# Record a comment and harvest any envelope-from it carries. $clause is the
# name of the clause the comment sits in (from/by/with/..., or undef if it
# precedes the first clause keyword), so callers can tell a comment the
# receiving server wrote on its own clause (e.g. "by host (via HTTP)") apart
# from one in the client-controlled from-clause.
#
sub _handle_comment {
  my ($self, $comment, $clause) = @_;

  # strip the outer parens
  my $inner = $comment;
  $inner =~ s/^\(//; $inner =~ s/\)$//;

  push @{$self->{comments}}, $inner;
  push @{$self->{clause_comments}->{$clause}}, $inner if defined $clause;

  # envelope-from / envelope-sender / return-path, anywhere
  if (!defined $self->{envfrom} && $inner =~ $ENVFROM_RE) {
    my $addr = $1;
    $addr =~ s/^<//; $addr =~ s/>$//;
    $addr =~ s/^\s+//; $addr =~ s/\s+$//;
    $self->{envfrom} = $addr;
  }
  return;
}

#
# Strip the angle brackets from the id clause.
#
sub _post_process {
  my ($self) = @_;

  # Drop the trailing date-time (and anything after it) from each clause. The
  # RFC separates the date from the stamp with ';', and the date lands at the
  # end of the last clause's value; trimming each clause at its last top-level
  # ';' removes it without hard-coding any (English) month or day names. Any
  # envelope-from in a post-date comment was already harvested during _parse,
  # so this does not lose it. A ';' inside a comment or quoted string is not a
  # separator and is left alone. (A stray mid-line ';', e.g. from SquirrelMail,
  # only trims a trailing ';' off whatever clause it ends up in.)
  for my $name (keys %{$self->{clauses}}) {
    $self->{clauses}->{$name} =
      _trim_at_last_toplevel_semi($self->{clauses}->{$name});
  }

  if (defined(my $id = $self->{clauses}->{id})) {
    $id =~ s/^<//; $id =~ s/>$//;
    $self->{clauses}->{id} = $id;
  }
  return;
}

# Return the string with everything from the last top-level (not inside a
# comment or quoted string) ';' onward removed, trailing whitespace trimmed.
sub _trim_at_last_toplevel_semi {
  my ($s) = @_;
  return $s unless defined $s && index($s, ';') >= 0;
  my ($depth, $inq, $pos) = (0, 0, -1);
  for (my $i = 0; $i < length $s; $i++) {
    my $c = substr($s, $i, 1);
    if ($c eq '\\') { $i++; next; }
    if ($inq) { $inq = 0 if $c eq '"'; next; }
    if ($c eq '"') { $inq = 1; next; }
    if ($c eq '(') { $depth++; next; }
    if ($c eq ')') { $depth-- if $depth > 0; next; }
    next if $depth > 0;
    $pos = $i if $c eq ';';
  }
  return $s if $pos < 0;
  $s = substr($s, 0, $pos);
  $s =~ s/\s+$//;
  return $s;
}

=back

=cut

1;
