#!/usr/bin/perl

use lib '.'; use lib 't';
use SATest; sa_t_init("neural_network");

use File::Path qw(rmtree);
use File::Spec;
use Storable qw(retrieve);
use Test::More;

use constant HAS_SQLITE => eval { require DBD::SQLite; 1 };
use constant HAS_AI_FANN => eval { require AI::FANN; 1 };

plan skip_all => 'AI::FANN not installed' unless HAS_AI_FANN;
plan tests => 67;

sub nn_reinit {
  my $extra = shift || '';
  rmtree("$userstate/NN") if -d "$userstate/NN";
  mkdir "$userstate/NN";
  tstprefs("
  loadplugin Mail::SpamAssassin::Plugin::NeuralNetwork

  neuralnetwork_data_dir	$userstate/NN
  neuralnetwork_min_spam_count	0
  neuralnetwork_min_ham_count	0
  neuralnetwork_min_vocab_hits	1

  body		NN_SPAM		eval:check_neuralnetwork_spam()
  describe	NN_SPAM		Email considered as spam by Neural Network
  score		NN_SPAM		1.0

  body		NN_HAM		eval:check_neuralnetwork_ham()
  describe	NN_HAM		Email considered as ham by Neural Network
  score		NN_HAM		-1.0

  $extra
");
}

# without arguments, check_neuralnetwork matches any prediction
nn_reinit("body NN_ANY eval:check_neuralnetwork()
  score NN_ANY 0.1");
ok(salearnrun("-L --spam data/spam/001", \&check_examined_token));
ok(salearnrun("-L --ham  data/nice/001", \&check_examined_token));

%patterns    = ( q{ 1.0 NN_SPAM }, '', q{ 0.1 NN_ANY }, '' );
%anti_patterns = ( q{ -1.0 NN_HAM }, '' );
sarun("-L -t < data/spam/001", \&patterns_run_cb);
ok_all_patterns();

%patterns    = ( q{ -1.0 NN_HAM }, '', q{ 0.1 NN_ANY }, '' );
%anti_patterns = ( q{ 1.0 NN_SPAM }, '' );
sarun("-L -t < data/nice/001", \&patterns_run_cb);
ok_all_patterns();

# Verify _tbuf accumulates one entry per class and retrain is suppressed.

nn_reinit("neuralnetwork_retrain_interval 0");

salearnrun("--ham  data/nice/001", undef);
salearnrun("--spam data/spam/001", undef);

{
  my $username   = lc((getpwuid($<))[0] || 'nobody');
  my $vocab_path = File::Spec->catfile($userstate, 'NN',
                                       "vocabulary-$username.data");

  ok(-f $vocab_path, "vocabulary file exists at $vocab_path");

  my $vocab = eval { retrieve($vocab_path) };
  ok(ref($vocab) eq 'HASH', 'vocabulary loaded as hashref');

  my $buf = $vocab->{_tbuf};
  ok(ref($buf) eq 'HASH', '_tbuf is a hashref');

  is(scalar(@{ $buf->{ham}  || [] }), 1, 'ham training buffer has 1 entry');
  is(scalar(@{ $buf->{spam} || [] }), 1, 'spam training buffer has 1 entry');
}

# After retrain_interval=1, _learns_since_retrain must reset to 0.

nn_reinit("neuralnetwork_retrain_interval 1");

salearnrun("--spam data/spam/001", undef);
salearnrun("--ham  data/nice/001", undef);

{
  my $username   = lc((getpwuid($<))[0] || 'nobody');
  my $vocab_path = File::Spec->catfile($userstate, 'NN',
                                       "vocabulary-$username.data");

  ok(-f $vocab_path, "vocabulary file created at $vocab_path");

  my $vocab = eval { retrieve($vocab_path) };
  ok(ref($vocab) eq 'HASH', 'vocabulary loaded as hashref');

  is($vocab->{_learns_since_retrain}, 0,
     '_learns_since_retrain resets to 0 after periodic retrain triggers');
}

# Ham-heavy stream (3 spam : 6 ham) must not collapse all predictions to HAM.

SKIP: {
  skip 'DBD::SQLite not installed', 2 unless HAS_SQLITE;

  nn_reinit("neuralnetwork_dsn dbi:SQLite:$userstate/NN/neural.db");

  for my $i (1..3) {
    my $f = sprintf("data/spam/%03d", $i);
    salearnrun("--spam $f", undef);
  }
  for my $i (1..6) {
    my $f = sprintf("data/nice/%03d", $i);
    salearnrun("--ham $f", undef);
  }

  my $any_spam = 0;
  for my $i (1..3) {
    my $f = sprintf("data/spam/%03d", $i);
    sarun("-L -t < $f", sub { $any_spam = 1 if join('', <IN>) =~ /1\.0 NN_SPAM/ });
  }
  ok($any_spam, 'at least one spam classified as spam (model not collapsed to ham)');

  my $any_ham = 0;
  for my $i (1..6) {
    my $f = sprintf("data/nice/%03d", $i);
    sarun("-L -t < $f", sub { $any_ham = 1 if join('', <IN>) =~ /-1\.0 NN_HAM/ });
  }
  ok($any_ham, 'at least one ham classified as ham after imbalanced training');
}

# SQLite backend regression

SKIP: {
  skip 'DBD::SQLite not installed', 3 unless HAS_SQLITE;

  nn_reinit("neuralnetwork_dsn dbi:SQLite:$userstate/NN/neural.db");

  salearnrun("--spam data/spam/001", undef);
  salearnrun("--ham  data/nice/001", undef);
  salearnrun("--spam data/spam/002", undef);
  salearnrun("--ham  data/nice/002", undef);

  my $correct_spam = 0;
  for my $i (1..2) {
    my $f = sprintf("data/spam/%03d", $i);
    sarun("-L -t < $f", sub { $correct_spam++ if join('', <IN>) =~ /1\.0 NN_SPAM/ });
  }
  is($correct_spam, 2, 'SQLite backend: all spam classified correctly');

  my $correct_ham = 0;
  for my $i (1..2) {
    my $f = sprintf("data/nice/%03d", $i);
    sarun("-L -t < $f", sub { $correct_ham++ if join('', <IN>) =~ /-1\.0 NN_HAM/ });
  }
  is($correct_ham, 2, 'SQLite backend: all ham classified correctly');

  # a correction replaces the first learn
  salearnrun("--ham  data/spam/002", undef);
  my $slots = DBI->connect("dbi:SQLite:$userstate/NN/neural.db")->selectcol_arrayref(
    "SELECT COUNT(DISTINCT slot) FROM neural_training_buffer GROUP BY class ORDER BY class");
  is("@$slots", '3 1', 'SQLite backend: a correction moves the message to ham');
}

# SQL counts are per message and the vocabulary stays within the cap

SKIP: {
  skip 'DBD::SQLite not installed', 6 unless HAS_SQLITE;

  nn_reinit("neuralnetwork_dsn dbi:SQLite:$userstate/NN/neural.db
  neuralnetwork_retrain_interval 1
  neuralnetwork_vocab_cap 60");

  for my $i (1..3) {
    salearnrun(sprintf("-L --spam data/spam/%03d", $i), undef);
    salearnrun(sprintf("-L --ham  data/nice/%03d", $i), undef);
  }
  my $dbh = DBI->connect("dbi:SQLite:$userstate/NN/neural.db", "", "", { RaiseError => 1 });
  my ($repeated, $wrong, $model) = $dbh->selectrow_array(
    "SELECT SUM(total_count > docs_count), SUM(spam_count + ham_count > docs_count),
            COUNT(model_position) FROM neural_vocabulary");
  ok($repeated, 'SQLite backend: some terms are repeated in a message');
  is($wrong, 0, 'SQLite backend: spam and ham counts are per message');
  ok($model > 0 && $model <= 60, "SQLite backend: model vocabulary is within the cap ($model)");

  # 20 spam and 20 ham learned: "both" terms are frequent but useless, the
  # "rare" ones are in spam only, one of them counted by an older version
  $dbh->do("DELETE FROM $_") for qw(neural_vocabulary neural_seen);
  $dbh->do("INSERT INTO neural_seen VALUES ('u', ?, ?)", undef, $_, $_ % 2 ? 'S' : 'H') for 1..40;
  my $ins = $dbh->prepare("INSERT INTO neural_vocabulary VALUES ('u', ?, ?, ?, ?, ?, ?)");
  $ins->execute("both$_", 100, 20, 10, 10, undef) for 1..10;
  $ins->execute('inmodel', 2, 2, 1, 1, 0);
  $ins->execute('rare1', 8, 8, 8, 0, undef);
  $ins->execute('rare2', 40, 10, 40, 0, undef);
  my $nn = bless({ dbh => $dbh, main => { username => 'u',
    conf => { neuralnetwork_vocab_cap => 10 } } }, 'Mail::SpamAssassin::Plugin::NeuralNetwork');
  require Mail::SpamAssassin::Plugin::NeuralNetwork;
  $nn->_prune_vocabulary_sql();
  my %left = map { $_ => 1 } @{ $dbh->selectcol_arrayref("SELECT keyword FROM neural_vocabulary") };
  ok($left{rare1} && $left{rare2}, 'SQLite backend: discriminative terms are kept');
  ok($left{inmodel}, 'SQLite backend: terms of the model are kept');
  is(scalar(keys %left), 10, 'SQLite backend: the other terms are pruned');
  delete $nn->{dbh};
}

# The training buffer is added to the SQL vocabulary only once

SKIP: {
  skip 'DBD::SQLite not installed', 3 unless HAS_SQLITE;

  nn_reinit("neuralnetwork_dsn dbi:SQLite:$userstate/NN/neural.db
  neuralnetwork_retrain_interval 1
  neuralnetwork_weight_prune_factor 0");

  # the same text with another message-id, so that the model keeps its size
  my $learn_copy = sub {
    my ($class, $file, $n, $args) = @_;
    open(my $in, '<', $file) or die "$file: $!";
    my $text = do { local $/; <$in> };
    close $in;
    $text =~ s/^Message-Id:.*$/Message-Id: <copy$n\@example.com>/mi or die "no Message-Id";
    my $copy = "$userstate/NN/copy$n";
    open(my $out, '>', $copy) or die "$copy: $!";
    print $out $text;
    close $out or die "$copy: $!";
    salearnrun("-L $args --$class $copy", undef);
  };
  my $max = sub {
    my $dbh = DBI->connect("dbi:SQLite:$userstate/NN/neural.db", "", "", { RaiseError => 1 });
    return join(' ', $dbh->selectrow_array(
      "SELECT MAX(spam_count), MAX(ham_count) FROM neural_vocabulary"));
  };

  salearnrun("-L --spam data/spam/001", undef);
  salearnrun("-L --ham  data/nice/001", undef);
  $learn_copy->('spam', 'data/spam/001', $_, '') for 1..2;
  is($max->(), '1 1', 'SQLite backend: a one-sided buffer is not counted yet');
  $learn_copy->('ham', 'data/nice/001', 3, "--cf='neuralnetwork_min_spam_count 100'");
  is($max->(), '1 1', 'SQLite backend: nor is one below the minimum counts');
  $learn_copy->('ham', 'data/nice/001', 4, '');
  is($max->(), '3 3', 'SQLite backend: the buffer is counted once');
}

# A model is only used with the terms it was trained on, not with others of
# the same number

SKIP: {
  skip 'DBD::SQLite not installed', 3 unless HAS_SQLITE;

  nn_reinit("neuralnetwork_dsn dbi:SQLite:$userstate/NN/neural.db
  neuralnetwork_retrain_interval 1
  neuralnetwork_weight_prune_factor 0
  neuralnetwork_vocab_cap 60");

  my $model_terms = sub {
    my $dbh = DBI->connect("dbi:SQLite:$userstate/NN/neural.db", "", "", { RaiseError => 1 });
    return $dbh->selectcol_arrayref("SELECT keyword FROM neural_vocabulary
      WHERE model_position IS NOT NULL ORDER BY model_position");
  };
  salearnrun("-L --spam data/spam/001", undef);
  salearnrun("-L --ham  data/nice/001", undef);
  my $terms = $model_terms->();

  my $sa = create_saobj();
  $sa->init(0);
  my ($nn) = grep { ref($_) =~ /::NeuralNetwork$/ } @{ $sa->{plugins}->{plugins} };
  my $check = sub {
    open(my $in, '<', 'data/spam/001') or die "data/spam/001: $!";
    my $mail = $sa->parse($in);
    close $in;
    $sa->check($mail)->finish();
    $mail->finish();
  };
  $check->();

  salearnrun("-L --ham  data/nice/002", undef);
  is_deeply($model_terms->(), $terms, 'SQLite backend: a network is not kept for other terms');

  # another process rebuilds the model
  salearnrun("-L --spam data/spam/002", undef);
  $nn->{_neural_model_load_time} = 0;
  $check->();
  is_deeply($nn->{_model_vocab_cache}, $model_terms->(),
    'SQLite backend: the terms are reloaded with the model');

  # a learn does not go on with the network that was in memory before it
  my $old = $nn->{neural_model};
  my $network;
  {
    no warnings 'redefine';
    local *Mail::SpamAssassin::Plugin::NeuralNetwork::_get_or_create_network =
      sub { $network = $_[0]->{neural_model}; return };
    open(my $in, '<', 'data/spam/003') or die "data/spam/003: $!";
    my $mail = $sa->parse($in);
    close $in;
    $nn->learn_message({ msg => $mail, isspam => 1 });
    $mail->finish();
  }
  ok($network && $network != $old, 'SQLite backend: a learn loads the model again');
  $sa->finish();
}

# A learn that prunes the terms trains the new network, although the table has
# other terms besides them

SKIP: {
  skip 'DBD::SQLite not installed', 1 unless HAS_SQLITE;

  nn_reinit("neuralnetwork_dsn dbi:SQLite:$userstate/NN/neural.db
  neuralnetwork_vocab_cap 250");

  my $retrain = "--cf='neuralnetwork_retrain_interval 1'";
  salearnrun("-L $retrain --spam data/spam/001", undef);
  salearnrun("-L $retrain --ham  data/nice/001", undef);
  salearnrun("-L --spam data/spam/002", undef);
  salearnrun("-L --ham  data/nice/002", undef);
  my ($model) = glob("$userstate/NN/*.model");
  # an untrained network has no hidden layers
  is(AI::FANN->new_from_file($model)->num_layers, 4,
    'SQLite backend: a network for pruned terms is trained');
}

# A term with other than ASCII characters is the same in SQL and in a message

SKIP: {
  skip 'DBD::SQLite not installed', 1 unless HAS_SQLITE;

  nn_reinit();
  require Mail::SpamAssassin::Plugin::NeuralNetwork;
  my $conf = { neuralnetwork_dsn => "dbi:SQLite:$userstate/NN/neural.db",
    neuralnetwork_vocab_cap => 10, neuralnetwork_cache_ttl => 0,
    neuralnetwork_min_spam_count => 0, neuralnetwork_min_ham_count => 0 };
  my $nn = bless({ main => { username => 'u', conf => $conf } },
    'Mail::SpamAssassin::Plugin::NeuralNetwork');
  $nn->_init_sql_connection($conf);
  my $term = "caf\x{e9}";
  utf8::upgrade($term);
  $nn->_save_vocabulary_to_sql({ $term => { total => 1, docs => 1, spam => 1 } });
  my (undef, $size) = $nn->_text_to_features($conf, "$userstate/NN", 1, 1, undef, [$term]);
  is($size, 1, 'SQLite backend: a non-ASCII term is not counted twice');
  delete $nn->{dbh};
}

# Forgetting a message removes all its tokens from the SQL vocabulary

SKIP: {
  skip 'DBD::SQLite not installed', 7 unless HAS_SQLITE;

  nn_reinit("neuralnetwork_dsn dbi:SQLite:$userstate/NN/neural.db
  neuralnetwork_retrain_interval 1");

  my $select = sub {
    my $dbh = DBI->connect("dbi:SQLite:$userstate/NN/neural.db", "", "", { RaiseError => 1 });
    return $dbh->selectrow_array($_[0]);
  };
  my $spam_count = sub {
    return $select->("SELECT SUM(spam_count) FROM neural_vocabulary
      WHERE keyword LIKE 'U*%' OR keyword LIKE 'D*%'");
  };
  my $counter = sub {
    return $select->("SELECT value FROM neural_vars WHERE variable = 'learns_since_retrain'");
  };
  my $change = sub {
    my $dbh = DBI->connect("dbi:SQLite:$userstate/NN/neural.db", "", "", { RaiseError => 1 });
    $dbh->do($_) for @_;
  };
  salearnrun("-L --spam data/spam/001", undef);
  salearnrun("-L --ham  data/nice/001", undef);
  my $learned = $spam_count->();
  ok($learned > 0, 'SQLite backend: the tokens of URIs are learned');
  is($counter->(), 0, 'SQLite backend: the model was just rebuilt');

  # nothing is forgotten if the training buffer or the vocabulary fails
  $change->("ALTER TABLE neural_training_buffer RENAME TO saved",
    "CREATE TABLE neural_training_buffer (broken INTEGER)");
  salearnrun("-L --forget data/spam/001", undef);
  is($spam_count->(), $learned, 'SQLite backend: no count changes without the training buffer');
  $change->("DROP TABLE neural_training_buffer",
    "ALTER TABLE saved RENAME TO neural_training_buffer",
    "CREATE TRIGGER broken BEFORE UPDATE ON neural_vocabulary
       BEGIN SELECT RAISE(ABORT, 'broken'); END");
  salearnrun("-L --forget data/spam/001", undef);
  is($select->("SELECT COUNT(*) FROM neural_seen WHERE flag = 'S'"), 1,
     'SQLite backend: a failed forget can be repeated');
  $change->("DROP TRIGGER broken");

  salearnrun("-L --forget data/spam/001", undef);
  is($spam_count->(), 0, 'SQLite backend: the tokens of URIs are forgotten');
  is($select->("SELECT COUNT(*) FROM neural_seen WHERE flag = 'S'"), 0,
     'SQLite backend: the message is forgotten');
  is($counter->(), 1, 'SQLite backend: the next learn rebuilds the model');
}

# A vocabulary cap of 0 is rejected, it would leave a single term

nn_reinit("neuralnetwork_vocab_cap 0");
{
  my $sa = create_saobj();
  $sa->init(1);
  is($sa->{conf}->{neuralnetwork_vocab_cap}, 10000, 'a vocabulary cap of 0 is rejected');
  $sa->finish();
}

nn_reinit("neuralnetwork_vocab_cap 1");
{
  my $sa = create_saobj();
  $sa->init(1);
  is($sa->{conf}->{neuralnetwork_vocab_cap}, 1, 'the minimum vocabulary cap is accepted');
  $sa->finish();
}

# Without SQL, learned messages are tracked and can be forgotten or corrected

nn_reinit();

{
  my $username = lc((getpwuid($<))[0] || 'nobody');
  my $load = sub { retrieve(File::Spec->catfile($userstate, 'NN', "$_[0]-$username.data")) };
  my $counts = sub {
    my $v = $load->('vocabulary');
    return join(' ', map { $_ || 0 } $v->{_doc_count}, $v->{_spam_count}, $v->{_ham_count},
      scalar @{ $v->{_tbuf}{spam} }, scalar @{ $v->{_tbuf}{ham} });
  };
  # terms still used by the model stay with zero counts
  my $terms = sub {
    my $t = $load->('vocabulary')->{terms};
    return { map { my $e = $t->{$_}; $_ => join(" ", map { $_ || 0 } @$e{qw(total docs spam ham)}) }
             grep { $t->{$_}{total} } keys %$t };
  };

  salearnrun("-L --spam data/spam/001", undef);
  salearnrun("-L --ham  data/nice/001", undef);
  my $before = $terms->();
  is($counts->(), '2 1 1 1 1', 'file backend: two messages learned');
  salearnrun("-L --spam data/spam/001", undef);
  is($counts->(), '2 1 1 1 1', 'file backend: a message is not learned twice');

  salearnrun("-L --spam data/spam/002", undef);
  is($counts->(), '3 2 1 2 1', 'file backend: another message learned');
  salearnrun("-L --forget data/spam/002", undef);
  is($counts->(), '2 1 1 1 1', 'file backend: message forgotten');
  is_deeply($terms->(), $before, 'file backend: forget restores the term counts');
  is($load->('vocabulary')->{_learns_since_retrain}, 100,
     'file backend: the next learn rebuilds the model');

  salearnrun("-L --ham data/spam/001", undef);
  is($counts->(), '2 0 2 0 2', 'file backend: a correction moves the message to ham');
  is(join('', sort values %{ $load->('seen') }), 'HH', 'file backend: and its record too');

  unlink(File::Spec->catfile($userstate, 'NN', "vocabulary-$username.data"));
  salearnrun("-L --forget data/spam/001", undef);
  is(scalar(keys %{ $load->('seen') }), 1, 'file backend: forget works without a vocabulary');
}

# Verify NeuralNetwork training/classification works fully independent of
# Bayes (use_bayes 0). Regression test for the bayes_scanner dispatcher
# being gated on the generic use_learner switch instead of use_bayes --
# previously, use_bayes 0 silently prevented learn_message/forget_message
# from ever firing for ANY plugin, not just Bayes.

nn_reinit("use_bayes 0");
ok(salearnrun("-L --spam data/spam/001", \&check_examined_token));
ok(salearnrun("-L --ham  data/nice/001", \&check_examined_token));

%patterns    = ( q{ 1.0 NN_SPAM }, '' );
%anti_patterns = ( q{ -1.0 NN_HAM }, '' );
sarun("-L -t < data/spam/001", \&patterns_run_cb);
ok_all_patterns();

%patterns    = ( q{ -1.0 NN_HAM }, '' );
%anti_patterns = ( q{ 1.0 NN_SPAM }, '' );
sarun("-L -t < data/nice/001", \&patterns_run_cb);
ok_all_patterns();

# --dump --plugin NeuralNetwork must show NeuralNetwork stats, and plain
# --dump (--plugin defaults to Bayes) must stay Bayes-only regardless of
# whether the NeuralNetwork plugin is enabled.

nn_reinit();
salearnrun("--spam data/spam/001", undef);
salearnrun("--ham  data/nice/001", undef);

my $nn_dump_output = '';
ok(salearnrun("--dump magic --plugin NeuralNetwork", sub { $nn_dump_output = join('', <IN>); }));
like($nn_dump_output, qr/non-token data: neuralnetwork nspam/,
     '--dump --plugin NeuralNetwork shows nspam stat');
like($nn_dump_output, qr/non-token data: neuralnetwork nham/,
     '--dump --plugin NeuralNetwork shows nham stat');
like($nn_dump_output, qr{ 1 +0  non-token data: neuralnetwork training buffer spam$}m,
     '--dump --plugin NeuralNetwork shows the buffered spam without SQL');
like($nn_dump_output, qr{ 1 +0  non-token data: neuralnetwork training buffer ham$}m,
     '--dump --plugin NeuralNetwork shows the buffered ham without SQL');
like($nn_dump_output, qr{ [1-9]\d* +0  non-token data: neuralnetwork learns since retrain$}m,
     '--dump --plugin NeuralNetwork shows the learns since retrain without SQL');

my $bayes_dump_output = '';
ok(salearnrun("--dump magic", sub { $bayes_dump_output = join('', <IN>); }));
unlike($bayes_dump_output, qr/neuralnetwork/i,
       '--dump defaults to Bayes-only, no neuralnetwork markers leak in');
